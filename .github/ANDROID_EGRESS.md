# Android app routing protection

The ARM64 VPN client offers an optional local choice of apps and relays. A fresh installation follows its ordinary profile. A previous installation with a saved selection keeps its app and relay choices.

## Setup

1. Select a working VPN profile. Stop the VPN, open **App settings → App routing protection** and select **Choose apps and relays**.
2. Select the apps to protect and at least one Snell v6 relay. Only nodes with a literal IP, a port and no detour are eligible. The app recognizes each relay by address and port. The label can change.
3. Select **Save and enable** and start the VPN. Check the status on the same card. The selector for protected traffic can switch between available selected nodes independently of the ordinary selector.

Use **Turn off** after stopping the VPN to return to ordinary routing. This keeps the previous selection. Profile changes never overwrite it. Removing an app, reinstalling one with a new Android UID or changing relay addresses may require editing the selection. On save, the editor refreshes the UIDs from Android and rechecks the current profile. Shared UIDs also share the protection boundary.

## What is checked

- Startup and reload validate the effective TUN configuration, including Android per-app overrides. The implementation requires one auto-routed TUN without conflicting exclusions. Bypass is disabled while protection is enabled.
- The profile remains the source of route and DNS restrictions. The protected branch applies restrictive rules conservatively, including direct destinations, bypasses, negative DNS answers and rejects, before allowing a relay. It can block a destination even if an earlier permissive rule would ordinarily match it. Removing a block from the profile can remove it for protected apps too. No second copy of the domain lists is maintained.
- Local and private destinations are rejected for protected traffic. Port 53 is intercepted by the VPN. DNS can use the profile's FakeIP server for A and AAAA. Other eligible lookups use the profile's default UDP resolver with a literal address through the protected selector. Local resolvers and unsupported defaults cannot substitute for that path.
- A relay that disappears or changes address is omitted. If no eligible relay or DNS transport remains, protected traffic is rejected and the live status is unavailable. Other identified apps retain their profile routes. Incompatible tunnel settings and damaged local state can prevent a VPN start.
- TCP, UDP and the fast UDP path check the actual outbound chain. Unknown owners, Android DNS brokers and isolated processes are treated conservatively, which can affect some traffic of other apps.
- A running VPN can answer a local Android service diagnostic for a specific package and UID. This checks live state against the current selection and can defer in-app updates during a short protected session. A stopped service, a configuration preview or a profile with no eligible path cannot provide a positive result.

This feature covers traffic entering this VPN. It cannot prevent an app from reading Android interface metadata, sending data inside permitted requests or connecting while outside the VPN. A live result indicates that a usable route was constructed. It does not test Internet availability, determine the public address behind a relay or attest to a remote service. Use appropriate Android VPN restrictions to cover downtime.

## Read-only route samples

A local diagnostic tool with access to Android service dumps can ask the running VPN how its current rules would handle selected names. The optional app routing protection must be active for the requested package and UID. The diagnostic checks the package identity and live selection before and after evaluating the rules. It does not start a VPN, place an update hold, perform DNS lookups or connect to the supplied hosts.

The service dump command `sfa-samples-v1` takes a fresh 32-character lowercase hex nonce, the package name, its decimal Android UID and a comma-separated list of up to 32 lowercase DNS names (4096 characters total). Invalid or stale requests return no sample. Treat a missing reply as inconclusive.

Each `SFA-SAMPLES-1` reply includes the nonce, version code, UID, selection digest, a digest of the package name and host list, and nine decisions per host in request order. The first three cover DNS A, AAAA and HTTPS. The next three cover TCP port 443 by name, IPv4 with name, and IPv6 with name. The final three cover UDP port 443 in the same order.

| Code | Decision |
| --- | --- |
| X | DNS name error (NXDOMAIN) |
| D | Connection rejected |
| F | FakeIP |
| P | Protected DNS resolver |
| R | Approved relay |
| O | Other path |
| ? | Unknown or unavailable |

The results describe rule decisions for synthetic inputs. They cannot establish what data an app sent or whether a remote service is reachable.

## Release procedure

The original Android signing identity and increasing version codes are sufficient. There are no additional approval keys, receipt assets or profile imports. An earlier client that expects a signed receipt needs a one-time manual APK update.

Pull requests check the Android patch, release logic and routing tests without packaging an APK. A publishable revision on `udpflow-testing` builds one unsigned ARM64 APK. A separate job checks the source pins, patch digest and run number before signing that artifact. The release metadata records both the unsigned and signed APK digests.

The build and signing jobs are isolated. Only the signing step receives the existing Android signing settings. Before publication, verify the source revision, release name and code, Android package, the SFA-GUARD-2 marker in the application manifest, certificate, native libraries, alignment and tests. Publish the signed APK, SFA-version-metadata.json and SHA256SUMS. The metadata includes the signed APK digest and guard_api 2. The updater checks a read-only snapshot of the downloaded APK before it requests a VPN stop. A version bump or metadata claim alone cannot replace the Android package checks.

Keep private profiles and signing credentials out of the repository and release artifacts.
