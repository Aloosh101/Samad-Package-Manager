# Principles

**Your System. Your Packages. Your Freedom.**

These principles guide implementation. They do not replace the
[current architecture](architecture.md) or its support limits.

## Independent package handling

SPM reads DEB/RPM/SAM metadata and archives without invoking native package
engines as fallbacks. Using existing compatible host libraries and native build
libraries is permitted; independence is not a claim that every dependency is
written in Rust or that the operating system has been reimplemented.

## Authenticated coordination and explicit authority

The daemon coordinates privileged package-management requests authenticated with
kernel socket credentials. The CLI handles review, consent and local session
operations. Socket access and user scope do not grant root authority. Environment,
archive-authentication, host-script and host-security integration decisions remain
separate. See [script compatibility](script-compatibility.md).

## Recoverable changes and truthful outcomes

Filesystem journals, database markers and retained environment generations support
recovery. Incomplete activation must be reported as incomplete. Arbitrary host
script side effects cannot be promised a complete automatic rollback; evidence
and explicit repair remain necessary when a boundary is unsupported.

## Compatible sharing

Content identities and immutable objects let applications share compatible bytes.
Different package builds and incompatible interfaces remain distinct. Host
providers require compatibility evidence. Hashes identify content; publisher
trust requires authentication. Archives, generations and metadata consume space
in addition to shared payloads, so there is no universal zero-overhead guarantee.

## Respect host security

Choose runtime compatibility independently of confinement. Required kernel
facilities and host policies are checked rather than bypassed. Installing SPM must
not disable SELinux/AppArmor, introduce broad allow rules or silently authorize
SUID or root maintainer scripts. Unknown requirements are explained before
activation. Correct labels alone do not certify every host policy.

## Distribution choice with explicit limits

Package format should not force unnecessary distribution lock-in. Cross-distribution
runtime support remains bounded by ABI, initialization, filesystem and security
requirements. A managed root can resolve supported differences; unsupported
behavior remains a failure, not fabricated success.

## Local caching and future distribution

Cached authenticated metadata and archives reduce repeated work. Freshness and
trust checks still apply. A local Unix socket is local IPC; peer-to-peer/LAN
package distribution remains planned and is not implemented by that socket.

## Evidence and documentation

Report what was changed, tested and not demonstrated. Keep current user guidance
separate from dated historical evidence and future plans. Disk-saving examples
are illustrative unless backed by an actual measurement. Do not advertise complete
application compatibility from merely passing dependency resolution or download.
