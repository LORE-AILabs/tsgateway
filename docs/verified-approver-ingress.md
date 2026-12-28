# Verified iPhone approval ingress

The iPhone connects directly to a separate Tailscale node on TCP 443. That node checks the phone's Tailscale login and stable node ID with WhoIs and relays the approval request to the gateway over loopback mTLS. The gateway checks the enrolled pair and the exact `approve:manage` or `approve:shell` bearer scope. Muse continues to use the existing Windows Serve endpoint for provisioning, requesting approval, and other operations.

With the default legacy policy and no enrollment configured, existing approvals keep working exactly as today. Enabling the attested listener with an empty enrollment denies all attested approvals. Both new listeners are opt-in. Make policy changes in `config/gateway.json` and restart the gateway to apply them. A configured legacy deadline takes effect at request time.

### Local policy review at startup

The gateway keeps the absolute configuration path, validated security settings, attested listener and legacy deadline in `gateway-policy.json` in the gateway account's private state directory. It records each scope separately in `legacy-approval-manage` and `legacy-approval-shell`. Keep these files together when backing up state.

On upgrade with existing state, a missing or damaged record, a different config path, or a change to the recorded settings (including removing a deadline), startup can stop for local review. Restore the original files if the change was unexpected. Otherwise, check the reported path against the intended installation and compare both allowlists, enrolled devices, listener, modes and deadline with the approved policy. Empty allowlists remove login restrictions. After approval, replace the contents of the indicated private `gateway-policy.json` with the exact `confirm <digest>` line from the startup error, without quotes, in UTF-8 without a BOM. Create the file there if missing. Restart to record the reviewed policy. Scope rollback still requires both edits in section 4.

## 1. Prepare the change

1. From the Windows console, confirm which executable and config file are in use. Record the installed Tailscale and gateway versions. Back up `gateway.json`, the Serve mapping, effective Grants and ACLs, and the original iPhone Shortcut URLs. Agree with the operator on the exact changes and overlap deadline before changing Serve, Grants, authentication or DNS. Schedule the gateway restarts and have local Admin UI and tray Panic OFF available. Restarts clear in-memory approval state, so submit fresh test requests after each restart.
2. While testing both paths, populate `security.approver_tailscale_users` with the login observed on the old Serve path. This limits legacy approval by login on Serve. Set the approved RFC 3339 deadline once both scopes can be retired by that time. The deadline retires **both** scopes, including `/disable`.
3. Create a dedicated standard Windows account for the ingress, separate from the gateway and `muse-shell` accounts. Grant both applications read access to the binary and config. Restrict config writes to authorized operators. Give each process access to its own TLS private key only. Keep the ingress auth-key file and state directory private to the ingress identity and trusted Windows system administrators. Muse and `muse-shell` must have no access to those files.

## 2. Issue the mTLS certificates

In a private staging directory on an operator-controlled machine, use OpenSSL 3 to create a dedicated CA and its two leaves. The gateway leaf uses `serverAuth` with an IP SAN for `127.0.0.1`. The ingress leaf uses `clientAuth`.

```sh
umask 077
openssl req -x509 -newkey rsa:3072 -sha256 -days 365 \
  -keyout approval-ca.key -out approval-ca.crt -subj '/CN=Gateway Approval CA' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign'

openssl req -new -newkey rsa:3072 -noenc -keyout gateway-attested.key \
  -out gateway-attested.csr -subj '/CN=Gateway Attested Listener'
openssl req -new -newkey rsa:3072 -noenc -keyout ingress-client.key \
  -out ingress-client.csr -subj '/CN=Gateway Approval Ingress'

cat > gateway-attested.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1
EOF
cat > ingress-client.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
EOF

openssl x509 -req -in gateway-attested.csr -CA approval-ca.crt -CAkey approval-ca.key \
  -CAcreateserial -sha256 -days 90 -extfile gateway-attested.ext -out gateway-attested.crt
openssl x509 -req -in ingress-client.csr -CA approval-ca.crt -CAkey approval-ca.key \
  -CAserial approval-ca.srl -sha256 -days 90 -extfile ingress-client.ext -out ingress-client.crt
openssl verify -CAfile approval-ca.crt -purpose sslserver -verify_ip 127.0.0.1 gateway-attested.crt
openssl verify -CAfile approval-ca.crt -purpose sslclient ingress-client.crt
```

Copy each leaf and its key to the matching account's protected directory and copy the CA certificate to both accounts. Keep the encrypted CA key offline and use this CA only for this gateway and relay. The gateway trusts client certificates issued by the configured CA. Restrict issuance to the dedicated ingress, track expiration, and rotate the CA trust and leaves if the ingress key is exposed.

## 3. Enroll the ingress and the iPhone

1. Confirm MagicDNS and HTTPS certificate provisioning in the tailnet's DNS settings. In the Tailscale admin console, create a short-lived, single-use, non-ephemeral auth key for the ingress. Use the approved tag if the ingress is tagged, or the chosen service identity if untagged. Store the key as plain text in the protected `auth_key_file` using an editor or an approved secret transfer. Keep it out of command arguments, shell history, and logs. Keep the file readable and nonempty on restart. tsnet uses the saved enrollment when it can, and re-enrollment requires a fresh key. The ingress node can be tagged because it is the HTTPS server. WhoIs rejects tagged **clients**, including a tagged iPhone. [Tailscale auth keys](https://tailscale.com/docs/features/access-control/auth-keys) · [MagicDNS and HTTPS setup](https://tailscale.com/docs/how-to/set-up-https-certificates)
2. With the iPhone connected to Tailscale, confirm its Tailscale IP in the app and match it to the device in the admin console. From a trusted tailnet member that can see the iPhone, query that IP. Check that `Node.Tags` is empty. Record `UserProfile.LoginName` as `tailscale_user` and `Node.StableID` as `stable_node_id` with its original capitalization. Recheck the pair in the gateway's verified audit entry during the smoke test.

   ```powershell
   $phoneIP = '<iPhone Tailscale IP>'
   $peer = tailscale whois --json $phoneIP | ConvertFrom-Json
   $peer.UserProfile.LoginName
   $peer.Node.StableID
   $peer.Node.Tags
   ```

3. Merge these example fields into the active config. Replace the example user, node ID, file paths, hostname and deadline. Enroll only the scopes authorized for this phone, and choose a free attested port outside the main and Serve ports. If `security.allowed_tailscale_users` is populated, it must also authorize the verified login.

   Gateway configuration fields

   ```json
   {
     "security": {
       "approver_tailscale_users": ["operator@example.com"],
       "verified_approvers": [
         {"scope": "approve:manage", "tailscale_user": "operator@example.com", "stable_node_id": "nExamplePhone"},
         {"scope": "approve:shell",  "tailscale_user": "operator@example.com", "stable_node_id": "nExamplePhone"}
       ],
       "legacy_approval": {"manage": "allow", "shell": "allow"}
     },
     "legacy_approval_until": "2030-11-30T18:00:00Z",
     "approval_attested_listener": {
       "enabled": true,
       "port": 18790,
       "cert_file": "C:/Gateway/attested/gateway-attested.crt",
       "key_file": "C:/Gateway/attested/gateway-attested.key",
       "client_ca_file": "C:/Gateway/attested/approval-ca.crt"
     }
   }
   ```

   Ingress configuration fields in the same file

   ```json
   {
     "approval_ingress": {
       "enabled": true,
       "hostname": "gateway-approval",
       "state_dir": "C:/Gateway/ingress/state",
       "auth_key_file": "C:/Gateway/ingress/auth-key.txt",
       "listen_addr": ":443",
       "gateway_url": "https://127.0.0.1:18790",
       "client_cert_file": "C:/Gateway/ingress/ingress-client.crt",
       "client_key_file": "C:/Gateway/ingress/ingress-client.key",
       "gateway_ca_file": "C:/Gateway/ingress/approval-ca.crt"
     }
   }
   ```

4. Restart the gateway from the Windows console and smoke-test the old Shortcuts. In a separate console under the ingress account, use the same release binary in `approval-ingress` mode. Build with `scripts/build-windows.ps1 -Console` if the release binary uses the Windows GUI subsystem and you need foreground diagnostics. `TAILSCALE_GATEWAY_ROOT` can select the shared installation directory containing `config/gateway.json`.

   ```powershell
   $env:TAILSCALE_GATEWAY_ROOT = 'C:\Gateway'
   & 'C:\Gateway\tsgateway.exe' approval-ingress
   ```

5. Confirm the ingress in the Machines page. Apply the approved Grant for the iPhone to reach TCP 443 on this node. Check effective rules for overlapping access to the ingress. Use its full MagicDNS name (such as `https://gateway-approval.<tailnet>.ts.net`) and normal iOS HTTPS verification. Duplicate the existing iPhone Shortcuts, changing the base URL and retaining each dedicated bearer, Face ID controls, and disable action. Run all checks below while both paths remain available.

## 4. Cut over one scope at a time

1. Make the verified Shortcuts the primary approval and emergency-stop actions. Confirm both verified disable actions locally before retiring a legacy route. Test `/shell` only if it has already been explicitly opted in and the operator approves the disposable Job Object test.
2. On the Windows console, set `security.legacy_approval.manage` to `verified_only`, restart the gateway, and verify the new Shortcut and 403 for all four old manage approval routes, including disable, via both Serve and direct loopback. Verify that Muse can submit a new manage request.
3. Repeat for `security.legacy_approval.shell`. Verify scope isolation, immediate iPhone shell disable and Job Kill. Keep the local tray Panic OFF and dedicated shell-account disable procedure available. Windows `tailscaled` and the embedded ingress are independent. Verify how to stop both locally and how to remove every effective remote access grant to both from the iPhone.
4. If a check fails during the approved overlap, stop the gateway. Each scope started with `verified_only` records that choice in the gateway account's private state directory. To restore legacy approval for just that scope while still authorized, set `security.legacy_approval.<scope>` to `"allow"` in `gateway.json` and replace the contents of `legacy-approval-manage` or `legacy-approval-shell` for that scope with the plain text `allow` locally. Restart the gateway. The deadline still applies.
5. After both scopes pass, remove the deadline and legacy Shortcut copies, keeping both modes `verified_only`. For later ingress failures, use the local controls and restore the last known-good verified configuration.

## 5. Deployment checks

Use disposable credentials in an isolated instance for negative tests that require a valid approver bearer. Keep production approver credentials on the iPhone. Record pass or fail for each check and stop cutover on failure.

| Check | Pass criteria |
| --- | --- |
| Existing Serve | `tailscale serve status --json` and `tailscale serve --help` confirm `8443` maps to the expected IPv4 loopback backend. An operator-approved isolated diagnostic sees the local proxy peer, one expected login from the iPhone and distinct or absent identities from other and tagged peers. Synthetic duplicate or conflicting login values supplied by clients are removed by Serve. |
| Grants | Verify effective Grants and ACLs with the iPhone, Muse, an unrelated peer and, where available, another device under the same login. Only approved clients reach each endpoint. In the isolated instance, a same-login device with a different node ID and a valid test bearer cannot approve. |
| Public exposure | `tailscale funnel status --json`, Serve status, tailnet policy and forwarding configuration show neither endpoint published. An off-tailnet client cannot reach a handler on either name. Probe without a bearer. |
| Windows binds and local access | `Get-NetTCPConnection -State Listen` and `netsh interface portproxy show all`, with firewall review and LAN/Tailnet probes, show Gateway, Admin UI and the attested backend restricted to loopback. The attested TLS handshake fails with a missing or wrong client certificate. After each cutover, old Serve and direct loopback return 403 for that scope's approval routes with an otherwise valid bearer. |
| WhoIs and mTLS | The iPhone verifies native HTTPS and the gateway audits `transport: attested_mtls`, `verified_user`, `verified_node` and `token_id`. Reconnect across IPv4 and IPv6 where applicable. Unknown, tagged, unenrolled or revoked peers and failed WhoIs never authorize approval. Caller-provided identity metadata has no effect, and untrusted local Windows accounts cannot read the relay key or modify enrollment. |
| Approval and emergency stop | Each verified Shortcut lists, approves, rejects and disables disposable requests for its scope, with consistent gate state and audit records. The wrong scope is denied. When shell is opted in, disable returns `gate_closed: true` and `all_terminated: true` for test jobs. Confirm Panic OFF, both Tailscale disconnects, the shell-account cutoff, and a representative Muse operation. |

Stop only processes launched for the verification, including their children.
