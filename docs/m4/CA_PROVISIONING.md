# M4 lab CA provisioning (local implementation; Ubuntu acceptance pending)

The proxy never creates a CA during normal startup. A missing, mismatched,
expired, or insecure CA key makes CA mode fail startup. Use a dedicated
directory owned by the dedicated `ngfw-proxy` account; do not place the key in
`/etc/ngfw` where the management API has group read access. The API runs as
`ngfw` and must fail `test -r` for the private key.

After building/installing the `ngfw-proxy` binary on Ubuntu:

Install the Ubuntu `acl` package before running the M4 asset installer; the
proxy receives search-only directory ACLs and never joins the privileged
`ngfw` group.

```bash
sudo bash scripts/install-m4-assets.sh
sudo install -d -o ngfw-proxy -g ngfw-proxy -m 0700 /var/lib/ngfw/ca
sudo -u ngfw-proxy /usr/local/lib/ngfw/ngfw-proxy ca init
sudo -u ngfw-proxy /usr/local/lib/ngfw/ngfw-proxy ca fingerprint
sudo stat -c '%a %U:%G %n' /var/lib/ngfw/ca /var/lib/ngfw/ca/ca.key /var/lib/ngfw/ca/ca.crt
sudo -u ngfw test ! -r /var/lib/ngfw/ca/ca.key
```

`ca init` refuses to overwrite an existing CA. It prints the SHA-256
fingerprint of the new certificate; `ca fingerprint` prints it again without
creating files. Set `NGFW_PROXY_CA_CERT` and `NGFW_PROXY_CA_KEY` to distinct
absolute paths to use another location. Export only `ca.crt` to lab clients
for trust installation. Never export or log `ca.key`.

The private directory must be mode 0700 and the key mode 0600. The certificate
is mode 0644. The leaf cache defaults to 1024 entries and a 24-hour TTL;
profile limits are validated in the M4 configuration. Leaf certificates last
at most seven days, are generated only for a valid DNS/IP target, and carry
the correct DNS or IP SAN. A client without SNI requires a verified original
destination IP for certificate selection; no placeholder certificate is made.

Install matching engine/API/proxy builds from the same checkout. The M4 asset
installer accepts `--proxy-binary /absolute/path/ngfw-proxy` and installs an
engine systemd drop-in adding the `ngfw-proxy` supplementary group. Restart
the engine once after installing that drop-in: it needs this membership to
assign its owned IPC socket to `root:ngfw-proxy` without CAP_CHOWN. The API
account remains outside that group. The proxy does not join `ngfw`: the M4
installer grants only directory traversal through `/etc/ngfw` and
`/var/lib/ngfw`, while the engine drop-in grants traversal through `/run/ngfw`
at each service start. This keeps the management token and privileged
`engine.sock` inaccessible to the proxy. Stop a running proxy before applying
an account/unit upgrade, then restart engine before starting proxy.

After provisioning the CA, run `systemctl enable --now ngfw-proxy.service`.
The proxy waits for the engine. Commit the M4 Candidate through the API; the
engine first requests listener/CA/worker preparation, then applies the kernel
snapshot. A failed preflight rejects activation. Do not install nft selector
or policy routing by hand. Use `scripts/verify-m4-linux.sh` for collection;
these installation steps do not by themselves constitute traffic acceptance.

## Inbound TLS for a published HTTPS service

Stage versioned artifacts under `/var/lib/ngfw/inbound-tls` or set
`NGFW_PROXY_INBOUND_TLS_ROOT` to another absolute path. Create the directory
as `root:ngfw-proxy` with mode `0750`. Install each private key as
`root:ngfw-proxy` with mode `0640`. Confirm the API account cannot traverse the
directory or read the key.

| Artifact | Content |
|---|---|
| `website-v1.crt` | PEM server certificate and intermediate chain, leaf first |
| `website-v1.key` | Matching PEM private key in a regular file |
| `origin-ca-v1.ca.crt` | PEM trust bundle for the backend when it uses a private issuer |

Add a dedicated security profile with `tls_mode: "DECRYPT"` and attach it to
the enabled ALLOW SESSION policy for the published server. Set explicit source
and destination zones and TCP service ports on the policy. With DNAT, match
the translated destination and port. In the advanced configuration editor,
set these fields on the profile's `request_gate`:

```json
{
  "enabled": true,
  "fail_mode": "CLOSE",
  "oversize_action": "BLOCK",
  "unsupported_encoding_action": "BLOCK",
  "inbound_certificate_ref": "website-v1",
  "inbound_server_name": "www.example.com",
  "upstream_server_name": "origin.example.com",
  "upstream_ca_ref": "origin-ca-v1"
}
```

The proxy requires the configured SNI and the same HTTP hostname. When
`upstream_server_name` is omitted, it verifies the upstream certificate against
`inbound_server_name`. When `upstream_ca_ref` is omitted, it uses the system
trust store for that upstream. The forwarded connection still targets the
destination selected by the firewall. The WAN client trusts the issuer of
`website-v1.crt`. Use a publicly trusted certificate for a public service.

Use Validate and Commit after provisioning the files. Activation checks the
certificate validity, hostname, matching key and referenced trust bundle.
Stage a new reference before rotating certificates, commit it with the policy
and retain the previous files while that version is eligible for rollback.
Install matching engine, API and proxy builds before enabling an inbound binding.

On the VMware lab, `tests/integration/m4/lab_inbound_tls.py` takes a directory
containing Linux builds of the three binaries. Run it as root with Suricata
and the M4 assets installed. It creates and removes three isolated network
namespaces and uses two test issuers.
