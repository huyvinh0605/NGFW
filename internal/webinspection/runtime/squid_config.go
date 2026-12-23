package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"path/filepath"
	"strings"

	"github.com/kltngfw/ngfw/internal/webinspection/bridge"
)

// SquidHTTPConfig is a local deployment input, never raw squid.conf from API.
// A selected HTTPS listener also requires the pinned signing identity and helper.
// Rendering is not permission to launch: the owner must Verify the bundle,
// stage immutable files, parse with the pinned binary, and verify listeners.
type SquidHTTPConfig struct {
	Runtime                                                 bridge.RuntimeBinding
	HTTP, Internal, ICAP                                    netip.AddrPort
	BridgeSocket                                            string
	BrokerUID                                               uint32
	ConntrackZone                                           uint16
	HeaderBytes, BodyBytes, ReadAheadBytes, ICAPConnections int
	RequestTimeoutSeconds                                   int
	TLSRequired                                             bool
	HTTPS                                                   netip.AddrPort
	TLS                                                     *SquidTLSIdentity
}
type SquidHTTPAssets struct {
	Configuration, Descriptor             []byte
	ConfigurationDigest, DescriptorDigest string
}

func squidPath(s string) bool {
	if !path.IsAbs(s) || path.Clean(s) != s || len(s) > 240 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/._-", c)) {
			return false
		}
	}
	return true
}
func localEndpoint(a netip.AddrPort) bool {
	return a.IsValid() && a.Addr() == netip.MustParseAddr("127.0.0.1") && a.Port() > 0
}
func bytesDigest(v []byte) string { s := sha256.Sum256(v); return hex.EncodeToString(s[:]) }

func RenderSquidHTTP(b *Bundle, c SquidHTTPConfig) (SquidHTTPAssets, error) {
	if b == nil || c.Runtime.Validate() != nil || c.TLSRequired != (c.TLS != nil) || c.TLSRequired != c.HTTPS.IsValid() || !localEndpoint(c.HTTP) || !localEndpoint(c.Internal) || !localEndpoint(c.ICAP) || c.HTTP == c.Internal || c.HTTP == c.ICAP || c.Internal == c.ICAP || !squidPath(c.BridgeSocket) || len(c.BridgeSocket) > 107 || c.HeaderBytes < 1024 || c.HeaderBytes > 64<<10 || c.BodyBytes < 1 || c.BodyBytes > 1<<20 || c.ReadAheadBytes <= c.HeaderBytes || c.ReadAheadBytes > (64<<10)+1 || c.ICAPConnections < 1 || c.ICAPConnections > 128 || c.RequestTimeoutSeconds < 1 || c.RequestTimeoutSeconds > 30 {
		return SquidHTTPAssets{}, ErrResource
	}
	// Bundle paths are fixed, with no include globs or API-specified extensions.
	mime, m, err := b.Artifact("squid/mime.conf")
	if err != nil || m.Kind != "CONFIG" {
		return SquidHTTPAssets{}, ErrArtifact
	}
	errorRoot := filepath.ToSlash(filepath.Join(b.root, "squid/errors"))
	mime = filepath.ToSlash(mime)
	unlinkd, helper, err := b.Artifact("squid/unlinkd")
	if err != nil || helper.Kind != "BINARY" {
		return SquidHTTPAssets{}, ErrArtifact
	}
	unlinkd = filepath.ToSlash(unlinkd)
	icon, iconFile, err := b.Artifact("squid/icons/SN.png")
	if err != nil || iconFile.Kind != "DATA" {
		return SquidHTTPAssets{}, ErrArtifact
	}
	iconRoot := filepath.ToSlash(filepath.Dir(icon))
	if !squidPath(mime) || !squidPath(errorRoot) || !squidPath(unlinkd) || !squidPath(iconRoot) {
		return SquidHTTPAssets{}, ErrArtifact
	}
	for _, name := range []string{"ERR_ACCESS_DENIED", "ERR_INVALID_REQ", "ERR_CANNOT_FORWARD", "ERR_ICAP_FAILURE"} {
		_, f, e := b.Artifact("squid/errors/" + name)
		if e != nil || f.Kind != "DATA" {
			return SquidHTTPAssets{}, ErrArtifact
		}
	}
	descriptor, err := json.Marshal(struct {
		Version int                   `json:"schema_version"`
		Runtime bridge.RuntimeBinding `json:"runtime"`
		Socket  string                `json:"bridge_socket"`
		UID     uint32                `json:"broker_uid"`
		Zone    uint16                `json:"conntrack_zone"`
	}{1, c.Runtime, c.BridgeSocket, c.BrokerUID, c.ConntrackZone})
	if err != nil {
		return SquidHTTPAssets{}, ErrArtifact
	}
	// Internal ordinary port satisfies Squid's own URL construction; its ACL is
	// always denied. Policy remains Engine-owned behind the protected TPROXY port.
	config := fmt.Sprintf(`visible_hostname sentinel-web
http_port %s tproxy name=sentinel-protected
http_port %s name=sentinel-internal
acl sentinel_protected myportname sentinel-protected
http_access allow sentinel_protected
http_access deny all
spoof_client_ip deny all
cache deny all
cache_mem 8 MB
access_log none
cache_store_log none
cache_log /dev/null
pid_filename none
mime_table %s
error_directory %s
unlinkd_program %s
icon_directory %s
shutdown_lifetime 1 seconds
pipeline_prefetch 0
request_header_max_size %d bytes
request_body_max_size %d bytes
client_request_buffer_max_size %d bytes
request_timeout %d seconds
client_idle_pconn_timeout 5 hours
read_timeout %d seconds
forward_max_tries 1
connect_retries 0
retry_on_error off
server_persistent_connections off
icap_enable on
icap_preview_enable off
icap_206_enable off
icap_persistent_connections off
adaptation_send_client_ip off
adaptation_send_username off
icap_service sentinel reqmod_precache bypass=0 max-conn=%d on-overload=block icap://%s/sentinel/reqmod/v1
adaptation_access sentinel allow all
always_direct allow all
`, c.HTTP, c.Internal, mime, errorRoot, unlinkd, iconRoot, c.HeaderBytes, c.BodyBytes, c.ReadAheadBytes, c.RequestTimeoutSeconds, c.RequestTimeoutSeconds, c.ICAPConnections, c.ICAP)
	if c.TLSRequired {
		if !c.TLS.valid() || !localEndpoint(c.HTTPS) || c.HTTPS == c.HTTP || c.HTTPS == c.ICAP || c.HTTPS == c.Internal {
			return SquidHTTPAssets{}, ErrResource
		}
		helper, artifact, e := b.Artifact("squid/security_file_certgen")
		if e != nil || artifact.Kind != "BINARY" || !squidPath(helper) {
			return SquidHTTPAssets{}, ErrArtifact
		}
		// The synthetic CONNECT is created by Squid to read the ClientHello.
		// External CONNECT is rejected by the protected connector.
		config = strings.Replace(config, "acl sentinel_protected myportname sentinel-protected", fmt.Sprintf(`https_port %s tproxy ssl-bump name=sentinel-tls tls-cert=/proc/self/fd/3 tls-key=/proc/self/fd/4 generate-host-certificates=on dynamic_cert_mem_cache_size=4MB
sslcrtd_program %s
sslcrtd_children 1 startup=1 idle=1
acl sentinel_first at_step SslBump1
ssl_bump peek sentinel_first
ssl_bump terminate all
sslproxy_cert_error deny all
acl sentinel_connect method CONNECT
acl sentinel_protected myportname sentinel-protected sentinel-tls`, c.HTTPS, helper), 1)
		config = strings.Replace(config, "adaptation_access sentinel allow all", "adaptation_access sentinel deny sentinel_connect\nadaptation_access sentinel allow all", 1)
	}
	out := SquidHTTPAssets{Configuration: []byte(config), Descriptor: descriptor}
	out.ConfigurationDigest = bytesDigest(out.Configuration)
	out.DescriptorDigest = bytesDigest(out.Descriptor)
	return out, nil
}
