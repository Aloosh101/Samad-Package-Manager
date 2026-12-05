# How SPM installs DEB and RPM applications

**Your System. Your Packages. Your Freedom.**

This describes the implementation shipped in the 0.4.0 beta, including its
current limits. DEB and RPM are input formats. SPM reads their metadata and
payloads itself; it does not delegate dependency solving or installation to
apt-get, dnf, rpm or dpkg. [Arabic illustrated guide](package-installation-flow.ar.md).

## From selection to a reviewed environment

```mermaid
flowchart TD
    A[Choose one or several application names] --> B[Choose repository channel and architecture]
    B --> C{Metadata refresh allowed?}
    C -->|Default| D[Refresh and authenticate repository metadata]
    C -->|--no-refresh| E[Use retained authenticated metadata]
    D --> F[Check signature, hashes, freshness and configuration]
    E --> F
    F --> G[Build or reuse dependency and capability index]
    G --> H[Solve reachable dependencies and candidate versions]
    H --> I{Complete supported solution?}
    I -->|No| X[Explain the missing requirement or conflict; stop]
    I -->|Yes| J[Download selected archives into preparation cache]
    J --> K[Verify archive identity and authenticated digest]
    K --> L[Safely extract into private staging]
    L --> M[Analyze scripts, ELF requirements and virtual paths]
    M --> N[Select and validate runtime and library providers]
    N --> O[Retain immutable objects and prepare reviewed plan]
    O --> P[Show runtime reason, libraries, permissions and limitations]
    P --> Q{Approve exact plan?}
    Q -->|No| R[No activation; prepared objects may remain cached]
    Q -->|Yes| S[Revalidate and activate descriptor, commands and desktop entries]
    S --> T[Report installed only when required activation steps succeed]
```

Preparation can download and retain archives **before** the final activation
approval. Download completion is neither installation nor proof that an application
can run. The current plan counters describe retained/new objects; they are not a
packet-level measurement of network traffic. `--no-refresh` suppresses metadata
refresh, not the download of missing package archives, signature checks or expiry
checks. An expired or insufficient cached index still fails.

Repository channel and concrete package identity matter. Debian, Ubuntu and Fedora
builds with the same name are not interchangeable version records. Initial fresh
requests allow the solver to try an older satisfiable candidate within the chosen
constraints. Explicit versions and deliberate upgrade targets remain pinned.

## How the two formats reach one dependency model

```mermaid
flowchart LR
    D[DEB metadata: package, version, architecture, Depends, Provides] --> I[SPM candidate and capability index]
    R[RPM metadata: package, EVR, architecture, Requires, Provides] --> I
    I --> C[Concrete package owner plus virtual capability and version]
    C --> S[PubGrub dependency solving]
    H[Verified host ABI evidence] --> S
    S --> P[Concrete selected package closure]
    P --> E[ELF validation of the prepared payloads]
```

RPM Provides are not limited to names containing `.so`. A virtual capability is
kept with its supplying package, relation/version and architecture. For example,
a language capability must resolve to its actual provider; it must not disappear
because it is not a shared-library name. Requirements for packages or initialization
are not silently replaced by host ABI evidence.

Opaque capability names and supported version relations are handled separately
from RPM rich dependency expressions. Full rich dependency syntax is not yet
supported; an unsupported reachable expression blocks the relevant installation.
An unrelated expression in an unselected package must not poison the whole index.

## Conflicts and runtime selection

```mermaid
flowchart TD
    A[Inspect ELF architecture, interpreter, DT_NEEDED and symbol interfaces] --> B{Verified compatible host provider?}
    B -->|Yes| C[Reuse host library with recorded path and digest]
    B -->|No| D{Compatible non-core library in selected package objects?}
    D -->|Yes| E[Use immutable private provider]
    D -->|No or core runtime incompatible| F{Complete coherent packaged GNU runtime?}
    F -->|Yes| G[Managed root with packaged interpreter and libc cohort]
    F -->|No| X[Block with an explanation]
    C --> H[Validate complete transitive closure]
    E --> H
    G --> H
    H --> I[Independently choose runtime permission policy]
```

Matching a filename is insufficient. Provider checks include ELF architecture,
SONAME and required version/symbol interfaces; transitive host dependencies are
included until the provider graph stabilizes. A coherent private GNU runtime
uses packaged providers throughout and validates the loader/libc cohort; it does
not mix arbitrary host libc components or replace the host's glibc. It requires a
complete selected closure and is not a universal foreign-distribution adapter.

Library compatibility and security confinement are separate axes. A private
library does not require granting root, SUID or broader host access. Conversely,
having all libraries does not prove that Chromium namespaces, AppArmor, GPU access,
runtime plugins or initialization are supported. Unsupported mandatory behavior
blocks activation; an environment approval is not root-script consent.

## How both applications find shared libraries

```mermaid
flowchart LR
    A[Application A descriptor] --> VA[A library view: SONAME links]
    B[Application B descriptor] --> VB[B library view: SONAME links]
    VA --> S[One immutable library package object]
    VB --> S
    VA --> H[Verified compatible host library]
    VB --> H
    VA --> PA[A-specific incompatible library version]
    VB --> PB[B-specific incompatible library version]
```

The applications do not need to understand DEB or RPM. Their ELF binaries request
interfaces such as `libexample.so.1` through `DT_NEEDED`. Each persisted descriptor
maps those names to validated providers. SPM publishes a generation-specific
directory of SONAME symlinks and supplies it as `LD_LIBRARY_PATH` when launching.
It checks that the links and provider identities still match the descriptor.

With a managed root, the view is exposed as `/spm-libraries`, package paths are
assembled inside that root, and the kernel's `PT_INTERP` path resolves to the
chosen loader. Absolute payload links such as
`/usr/lib/python3.11/sitecustomize.py -> /etc/python3.11/sitecustomize.py` resolve
inside the managed tree. Store objects are read-only and cannot be used as an
application's writable installation root. Legacy ELF RPATH and unmodeled dynamic
loading can still require an explicit adapter or be rejected.

Sharing is by the same immutable package object and verified host provider, not
by pretending two different distro builds have identical contents. A single
library filename does not justify deduplicating incompatible implementations.

## Disk-space example: illustrative, not a benchmark

Assume two application payloads of 40 MiB and 60 MiB and the **same** 100 MiB
library object needed by both:

```mermaid
flowchart LR
    subgraph Copies[Separate copied environments: 300 MiB]
      A1[A payload 40] --> L1[Library copy 100]
      B1[B payload 60] --> L2[Library copy 100]
    end
    subgraph Shared[Shared immutable object: 200 MiB plus metadata]
      A2[A payload 40] --> L[Library object 100]
      B2[B payload 60] --> L
    end
```

| Accounting model | Payload bytes in this example |
| --- | ---: |
| Two copied library payloads | 40 + 100 + 60 + 100 = 300 MiB |
| One shared library object | 40 + 60 + 100 = 200 MiB |
| Avoided duplicate library payload | 100 MiB, about 33% of that baseline |

For N applications sharing an object of size L, avoided duplicate payload is
`(N - 1) × L`. A compatible host provider can also avoid a separate managed copy
when package semantics permit. Real disk usage additionally includes archives,
staging, filesystem allocation, descriptors, managed views and retained rollback
generations. SPM does not claim these illustrative savings were measured for
Blender, Fastfetch or Fluxer. Removing an application must not free an object still
referenced by another application, retained generation or preparation request.

## Scope and known beta boundaries

The diagram describes repository application planning. Local DEB/RPM archives
currently have a separate exact-byte authentication/consent path and are not yet
fully connected to the same managed planner. Personal-scope plan activation,
arbitrary lifecycle scripts, full RPM rich expressions and regular RPM CPIO
hardlinks remain incomplete or unsupported. Host extraction intentionally has
stricter path rules than managed extraction. GUI startup
is application-dependent. Do not interpret this diagram as a universal GUI support claim.

Implementation references: [planning](../src/package/environment/install.rs),
[solver](../src/package/solver.rs), [provider selection](../src/package/environment/resolve.rs),
[foreign runtime](../src/package/environment/foreign.rs),
[generation views](../src/package/environment/references.rs),
[launch](../src/package/environment/launch.rs),
[virtual root](../src/package/environment/virtual_root.rs),
[script compiler](../src/package/compatibility/parser.rs).
