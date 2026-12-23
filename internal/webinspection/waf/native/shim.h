#ifndef SENTINEL_WAF_SHIM_H
#define SENTINEL_WAF_SHIM_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct wi_handle wi_handle;
typedef struct { const unsigned char *name, *value; size_t name_len,value_len; } wi_header;
typedef struct { uint64_t id; uint8_t phase,severity; } wi_match;
typedef struct {
    uint32_t error, phases, intervention, status, score_present, score, match_count, truncated;
    wi_match matches[64];
} wi_result;
enum { WI_OK=0, WI_NATIVE_ERROR=1, WI_BODY_PARSE_ERROR=2, WI_BODY_LIMIT=3 };
int wi_prepare_audit(void);
int wi_load(const char *path, size_t body_limit, wi_handle **out);
char *wi_library_path(void);
int wi_inspect(wi_handle *, const char *id, const char *client, int client_port,
    const char *server, int server_port, const char *uri, const char *method,
    const char *version, const wi_header *headers, size_t count,
    const unsigned char *body, size_t length, wi_result *out);
void wi_close(wi_handle *);
#ifdef __cplusplus
}
#endif
#endif
