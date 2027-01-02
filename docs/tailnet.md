# Private transport

The probe reaches the ingestion API through an embedded Tailscale node (`tsnet`). No Tailscale client has to be installed. Measurements and inventory keep using the network of the machine.

## What the probe guarantees

- **Outgoing connections only**, to port 443 of a tailnet machine whose full name is `sync.host`. The name is looked up in the list of tailnet machines, never in a DNS.
- **No fallback**: a machine absent from the tailnet gives an error. The connection is opened in the internal network stack of the tunnel, which has no direct access to the Internet.
- **Nothing comes in**, even if the tailnet policy allows it. No SSH, Serve, Funnel, route or exit node.
- **Mandatory tag**: the probe refuses to send if `tag:probe` is not the only tag of its identity.
- **No log sent to Tailscale** and no port opening request to the box. These features, like the commands that the coordination server can address to a node, are removed at build time by the `Makefile`. **A binary built without `make` does not remove them all**: only the logs and the requests to the box then remain blocked.

## Network flows to allow

With `mode = "sync"` and a key, the machine contacts the Tailscale servers over HTTPS (coordination and relays) and sends UDP (STUN, WireGuard tunnel). If UDP is blocked, the HTTPS relay is enough. In `local` mode, or without enrollment, nothing is sent.

Before each series of batches, the probe uses the same STUN exchange to ask the relays for its current public address, and declares it to the API: see the [contract](ingestion.md#public-address). It contacts no other service for this. It waits 5 s at most. If UDP is blocked, the address stays unknown and the batch leaves without it.

## Preparing a tailnet

Use a tailnet reserved for the MSP, and another one for tests.

1. Apply by hand the policy proposed in [tailscale-policy.hujson](tailscale-policy.hujson), after review. **Remove the permissive general rule** created by default: it would cancel the isolation.
2. Check that MagicDNS is active. The full name of the API (`machine.tailnet-name.ts.net`) is the value of `sync.host`.
3. Give the API a certificate valid for this name.
4. The API recognizes the probes by their Tailscale identity: it must see the real connection, see the [contract](ingestion.md#access-and-identity).

## Enrolling a probe

1. In the console, create a **single-use**, non-ephemeral authentication key, with the `tag:probe` tag and a short expiration. An OAuth or API key is refused.
2. Give it to the [installation script](operations.md#installation-script). By hand: put it in `<state_dir>/enroll.key`, in mode 0600, readable and deletable by the service account.
3. Start the probe. With a waiting key, it connects at once and appears in the console under the name `probe-` and the first 8 characters of its identifier. The key is deleted after success.

The identity is then in `<state_dir>/tsnet`. Never copy it to another probe or into an image.

| `probe status` | What to do |
|---|---|
| Probe not enrolled | Deliver a key |
| Enrollment key unusable or refused | Check mode 0600, then create a new key |
| Identity revoked or expired | Intended: nothing to do. Otherwise, deliver a new key |
| Waiting for approval | Approve the machine, or create a pre-approved key. The probe checks about once a minute |
| Identity without `tag:probe` as its only tag | Delete the machine, correct the key |
| API absent from the private network, or not allowed | Check `sync.host`, the API machine and the policy |

Once corrected, the probe retries by itself, after about one hour at the latest, or within 5 min after a restart.

## Revoking a probe

Block the probe in the API, then delete the machine in the Tailscale console. Also revoke its certificate or token, if it has one. The data not yet sent remains on the probe.

## Validating in a test tailnet

With the policy above and three single-use keys (one `tag:ingest`, two `tag:probe`):

```sh
make lab-build
scripts/lab-p14.sh    # without sudo, 2 min, then one machine to delete in the console
```
