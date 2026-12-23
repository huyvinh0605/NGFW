//go:build linux && cgo && modsecurity

#include "shim.h"
#include <modsecurity/modsecurity.h>
#include <modsecurity/rules_set.h>
#include <modsecurity/transaction.h>
#include <modsecurity/rule_message.h>
#include <modsecurity/intervention.h>
#include <modsecurity/collection/collection.h>
#include <algorithm>
#include <climits>
#include <cstring>
#include <memory>
#include <string>
#include <dlfcn.h>

#if MODSECURITY_VERSION_NUM != 30180100
#error SENTINEL requires the pinned ModSecurity 3.0.18 headers
#endif

struct wi_handle {
    modsecurity::ModSecurity engine;
    modsecurity::RulesSet rules;
    size_t body_limit=0;
};

namespace {
void discardLog(void *,const void *) noexcept {}
void matched(void *opaque,const void *message) noexcept {
    if (!opaque || !message) return;
    auto &out=*static_cast<wi_result *>(opaque);
    try {
        const auto &m=*static_cast<const modsecurity::RuleMessage *>(message);
        const auto phase=m.getPhase();
        if (m.m_rule.m_ruleId<=0 || m.m_rule.m_ruleId>INT_MAX || phase<1 || phase>2 || m.m_severity<0 || m.m_severity>7) {out.error=WI_NATIVE_ERROR;return;}
        if (out.match_count==64) {if (out.truncated<UINT32_MAX) ++out.truncated;return;}
        out.matches[out.match_count++]={static_cast<uint64_t>(m.m_rule.m_ruleId),static_cast<uint8_t>(phase),static_cast<uint8_t>(m.m_severity)};
        // Never copy message/data/match/tags or invoke RuleMessage::log().
    } catch (...) {out.error=WI_NATIVE_ERROR;}
}
struct CollectMessages {
    modsecurity::Transaction &tx;
    wi_result &out;
    ~CollectMessages() noexcept {
        // 3.0.18 intentionally omits disruptive matches from serverLog().
        // Read the request transaction's structured messages once instead of
        // losing the blocking rule. Freeze the verdict before phase 5.
        for(const auto &message:tx.m_rulesMessages) matched(&out,&message);
        // Only the typed matches leave this sandbox. Logging must not affect inspection.
        try { tx.processLogging(); } catch (...) {}
    }
};
bool intervention(modsecurity::Transaction &tx,wi_result &out) {
    modsecurity::ModSecurityIntervention value{};
    modsecurity::intervention::clean(&value);
    struct Cleanup {modsecurity::ModSecurityIntervention &v; ~Cleanup(){modsecurity::intervention::free(&v);}} cleanup{value};
    const bool active=tx.intervention(&value);
    if (active && value.disruptive) {
        if (value.status<400 || value.status>599 || value.url || value.pause) {out.error=WI_NATIVE_ERROR;return true;}
        out.intervention=1;out.status=value.status;return true;
    }
    return false;
}
void score(modsecurity::Transaction &tx,wi_result &out) {
    auto s=tx.m_collections.m_tx_collection->resolveFirst("blocking_inbound_anomaly_score");
    if (!s || s->empty()) return;
    uint32_t value=0;
    if (s->size()>7) {out.error=WI_NATIVE_ERROR;return;}
    for (char c:*s) {if (c<'0'||c>'9') {out.error=WI_NATIVE_ERROR;return;} value=value*10+unsigned(c-'0');}
    if(value>1000000) {out.error=WI_NATIVE_ERROR;return;}
    out.score_present=1;out.score=value;
}
bool bodyAccess(const modsecurity::Transaction &tx,const wi_handle &h) {
    return tx.m_requestBodyAccess==modsecurity::RulesSetProperties::PropertyNotSetConfigBoolean ?
        h.rules.m_secRequestBodyAccess==modsecurity::RulesSetProperties::TrueConfigBoolean :
        tx.m_requestBodyAccess==modsecurity::RulesSetProperties::TrueConfigBoolean;
}
}

// Pin the library's serial sink before seccomp. No user rules or paths here.
// libmodsecurity reuses its shared file handle when loading the sealed profile.
extern "C" int wi_prepare_audit(void) {
    try {
        static modsecurity::RulesSet sink;
        return sink.load("SecAuditEngine RelevantOnly\nSecAuditLogType Serial\nSecAuditLogParts AZ\nSecAuditLog /dev/null\n") >= 0;
    } catch (...) { return 0; }
}
extern "C" int wi_load(const char *path,size_t body_limit,wi_handle **out) {
    if(!out) return WI_NATIVE_ERROR;
    *out=nullptr;
    try {
        if(!path || !body_limit || body_limit>(4u<<20)) return WI_NATIVE_ERROR;
        auto h=std::make_unique<wi_handle>();
        if(h->engine.whoAmI().find("ModSecurity v3.0.18 ")!=0) return WI_NATIVE_ERROR;
        h->engine.setServerLogCb(discardLog,modsecurity::RuleMessageLogProperty);
        // The caller has verified/sealed all include paths. No URI is supplied
        // by the HTTP caller. Do not expose the native parser's free-text error.
        if(h->rules.loadFromUri(path)<0) return WI_NATIVE_ERROR;
        using P=modsecurity::RulesSetProperties;
        if(h->rules.m_secRuleEngine!=P::EnabledRuleEngine || h->rules.m_secRequestBodyAccess!=P::TrueConfigBoolean ||
           h->rules.m_requestBodyLimitAction!=P::RejectBodyLimitAction || !h->rules.m_requestBodyLimit.m_set ||
           h->rules.m_requestBodyLimit.m_value!=body_limit || !h->rules.m_requestBodyNoFilesLimit.m_set ||
           h->rules.m_requestBodyNoFilesLimit.m_value!=body_limit || h->rules.m_debugLog->getDebugLogLevel()!=0) return WI_NATIVE_ERROR;
        h->body_limit=body_limit;
        *out=h.release();return WI_OK;
    }catch(...){return WI_NATIVE_ERROR;}
}
extern "C" char *wi_library_path(void) {
    try {
        Dl_info info{};
        if(!dladdr(reinterpret_cast<void *>(&modsecurity::msc_who_am_i),&info) || !info.dli_fname) return nullptr;
        return strdup(info.dli_fname);
    }catch(...){return nullptr;}
}

extern "C" int wi_inspect(wi_handle *h,const char *id,const char *client,int client_port,
    const char *server,int server_port,const char *uri,const char *method,const char *version,
    const wi_header *headers,size_t count,const unsigned char *body,size_t length,wi_result *out) {
    if(!out) return WI_NATIVE_ERROR;
    *out={};
    try {
        if(!h || !id || !client || !server || !uri || !method || !version || count>256 || (count&&!headers) || (length&&!body)) return WI_NATIVE_ERROR;
        if(length>h->body_limit) {out->error=WI_BODY_LIMIT;return WI_OK;}
        // Destruction happens before returning to Go. No transaction pointer,
        // request body pointer or callback object survives this synchronous call.
        modsecurity::Transaction tx(&h->engine,&h->rules,id,out);
        CollectMessages messages{tx,*out};
        if(!tx.processConnection(client,client_port,server,server_port) || !tx.processURI(uri,method,version)) return WI_NATIVE_ERROR;
        for(size_t i=0;i<count;i++) if(!tx.addRequestHeader(headers[i].name,headers[i].name_len,headers[i].value,headers[i].value_len)) return WI_NATIVE_ERROR;
        out->phases=1;
        if(!tx.processRequestHeaders()) return WI_NATIVE_ERROR;
        if(intervention(tx,*out)) {score(tx,*out);return WI_OK;}
        if(!bodyAccess(tx,*h) || tx.getRuleEngineState()!=modsecurity::RulesSetProperties::EnabledRuleEngine) return WI_NATIVE_ERROR;
        if(length && !tx.appendRequestBody(body,length)) {out->error=WI_BODY_LIMIT;intervention(tx,*out);return WI_OK;}
        out->phases=2;
        if(!tx.processRequestBody()) {out->error=WI_BODY_PARSE_ERROR;}
        intervention(tx,*out);
        if(tx.m_variableInboundDataError.m_value=="1") out->error=WI_BODY_LIMIT;
        else if(tx.m_variableReqbodyError.m_value=="1" || tx.m_variableReqbodyProcessorError.m_value=="1") out->error=WI_BODY_PARSE_ERROR;
        score(tx,*out);
        return WI_OK;
    }catch(...){out->error=WI_NATIVE_ERROR;return WI_NATIVE_ERROR;}
}
extern "C" void wi_close(wi_handle *h) {try {delete h;}catch(...){} }
