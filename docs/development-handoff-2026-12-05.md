# Development handoff — 2026-12-05

Copyright (C) 2026 astech team
Contact: astech.iq@gmail.com

## Read first

1. docs/superpowers/specs/2026-12-05-mvp-beta-integration.md
2. docs/superpowers/plans/2026-12-05-mvp-beta-integration.md
3. docs/application-environments.md and docs/script-compatibility.md
4. The relevant current source, repository instructions and existing tests.

The latest user requested documentation and a prompt for a new conversation.
This handoff did not authorize implementing the new plan in the originating turn.
The execution prompt below is intended for the user to paste in that new chat.

## Repository and operating constraints

- Workspace: /home/ilya/Projects/Samad-Package-Manager.
- Branch at handoff: codex/independent-engine; extensive modified AND untracked
  implementation, much of it predating this feature. Inspect status; never reset,
  clean, discard or replace it with a clean HEAD checkout.
- graphify-out/graph.json exists; query it for relationships, then verify current
  source because the graph can be stale. Do not rebuild it unnecessarily.
- No automatic commits, pushes, history rewrites or public releases. No application
  installation on the primary host; user wants to test apps personally.
- No raw host-script execution as a development test. Use disposable roots and
  delegated services for privileged fixtures. Never put a password in commands,
  logs, source or prompts. OS authentication dialogs are the supported local path.
- Implementation code first, tests afterwards, as expressly requested by user.
  Prefer focused tests; run the full integration gate once before completion.
- Team identity/contact only as above. Product CLI output English; chat Arabic.
- Existing system libraries/tools are allowed; independence means no external
  apt-get/dnf/rpm/dpkg package engine fallback, not rebuilding libc or the OS.

## What was actually delivered before this new plan

Historical verified local deployment: SPM 0.4.5, all five binaries under
/usr/local/bin, matching release hashes, root-owned mode0755. The matching daemon
was active; Delegate=yes, DelegateSubgroup=daemon. Backup:
/var/backups/spm/local-20261205T083414Z. Recheck live state before assuming it is
unchanged; do not deploy again simply because an older ledger says pending.

The five binaries are spm, spmd, spm-sandbox-worker, spm-runtime-worker and
spm-script-worker. Script protocol: private-debian-v1; sandbox protocol:
environment-v1. Relevant deployment helper (inspect before reuse):
.superpowers/sdd/2026-12-04-application-environments/deploy-local.py.

Delivered script work:
- Canonical local archive paths and daemon-private exact-byte snapshots.
- --allow-unsigned-local: missing local DEB/RPM signature only, exact SHA-256,
  terminal typed confirmation, no -y consent; invalid present signatures fail.
- Independent explicit fresh local-DEB --system --allow-host-script
  --acknowledge-system-risk consent; uncontained root risk, audit/repair records,
  exact bytes/scripts/phases and no inherited dependency/upgrade/removal grant.
  Local host-script Pre-Depends is explicitly refused.
- Native AST/action recipes plus an explicit private compatibility request flow
  for fresh acyclic DEB environments on Linux x86_64. Unknown helpers can fail;
  generic RPM, upgrade/removal and foreign loader adapters are not complete.
- Private worker mounts/network/IPC/UTS/PID/user namespaces, parent-written UID/GID
  map0->host65534 via handshake, cleared capabilities, seccomp, no-new-privileges,
  bounded memory/swap/pids/CPU/tmpfs and parent-death/cancellation boundaries.
- Reserved directory/device path protections, private output permission retention
  and public-write stripping, exact request replay prevention, input/output GC pins.
- Five-binary build/install plumbing and service delegation migration/drop-in.

## Evidence, including limits

Logs are under .superpowers/sdd/2026-12-05-script-compatibility/ (local artifacts,
not a reason to publish them). Read actual files before quoting counts.

- tests.log: historical full ordinary suite, 682 library passes, four ignored,
  command/binary checks passing before the last focused changes. This was not a
  fresh full-suite run against every subsequent source revision.
- targeted.log: 20 compatibility tests passed after relevant review fixes.
- predepends-test.log: folded/duplicate Pre-Depends policy test passed.
- independence.log: signed isolated engine-free DEB/RPM/SAM lifecycle passed.
- clippy.log: strict all-target Clippy passed before later focused changes;
  do not misrepresent it as covering every subsequent revision.
- release.log: optimized build of all five binaries passed for deployed artifacts.
- privileged-tests.log: complete private worker fixture passed against the exact
  release worker in 12.96s, including UID mapping, private modes, GC retention,
  reserved-path attack rejection, >32 phases, unsafe output rejection/renew,
  replay rejection and pidfd cancellation. No primary-host application activation.
- deployment.log: successful five-binary local deployment and backup path above.
- Post-deploy read-only checks matched all five hashes and root0755 modes; CLI
  version/protocols and spm ps confirmed the matching running daemon.

Earlier failed fixtures found real setup issues (delegated controller enabling,
outside-parent UID mapping), which were corrected. A debug-worker cancellation
readiness timeout was resolved by using the 3.3 MiB release worker instead of the
237 MiB debug worker and a maximum60s readiness deadline. This is not a reason to
skip isolation checks when those boundaries change.

No claim: Blender/Steam/Fluxer successfully installed or run; comprehensive GUI/GPU
or distro script compatibility; new user-scope/CLI publication flow complete.

## Why the next work is necessary

User installed hello and approved a valid environment plan. SPM reported success,
but hello was not on PATH because environment activation does not publish CLI
launchers. The global launcher directory was already on PATH in the inspected
session. The shell's zypper suggestion was command-not-found behavior.

Without sudo the CLI enters a legacy plan path denied by the daemon, despite an
existing legacy user install backend. Never solve this by dropping all root gates.
Unify scope-aware planning and ownership first. During later read-only inspection,
hello had a retained generation but no current.json: live state can change, so do
not assume it is currently installed or install it to recreate the user's report.

Other findings: generic caveats force confidence low; dependency planning rebuilds
authenticated indexes even though search caches its catalog; differing search
sources/builds are valid distinct records; selected channels/priorities need clear
explanation. Native translation/D-Bus already exist; expand them without claiming
all paths of arbitrary scripts are statically knowable. Coverage percentages and
disk superiority in the pasted discussion were unmeasured suggestions, not facts.

## Prompt to paste into a new conversation

```text
تابع تطوير SPM في /home/ilya/Projects/Samad-Package-Manager وفق خطة MVP الموثقة.
اقرأ أولًا docs/development-handoff-2026-12-05.md، ثم المواصفة والخطة المشار إليهما
في بدايته، وافحص الكود الحالي. هذا طلب تنفيذ للخطة، وليس إعادة تحليل فقط.

ابدأ بأولويات P0: توحيد التثبيت الشخصي والعام، نشر مشغّلات أوامر الطرفية دون تجاوز
بيئة التطبيق، اكتمال التفعيل والاسترداد، ثم التحديث والحذف والرجوع مع ملكية صحيحة.
بعدها أكمل وضوح التوصيات وكاش الفهرسة والتوسعات المحدودة للترجمة الحتمية كما بالخطة.

احفظ كل التعديلات السابقة والملفات غير المتتبعة. اكتب كود التنفيذ أولًا ثم الاختبارات؛
اختبر السلوك المتغير تحديدًا ثم نفذ بوابة تحقق شاملة واحدة قبل إعلان الاكتمال.
لا تستعمل apt-get/dnf/rpm/dpkg كمحركات احتياطية، ولا توسّع الاستثناءات أو تلغِ
حدود root لمجرد تمرير التثبيت الشخصي. لا تثبّت أي تطبيق على جهازي ولا تختبر
سكربتات المضيف الخام؛ استخدم بيئات مؤقتة. لا تعمل commit أو push أو إصدارًا عامًا.

الهوية astech team والتواصل astech.iq@gmail.com، ومخرجات المنتج إنكليزية.
تابع باستقلالية ضمن الخطة، ووثّق القرارات ونتائج التحقق وحدود الدعم بصدق.
نسخة 0.4.5 السابقة منشورة محليًا؛ تحقق من الحالة الحالية قبل أي تحديث SPM لاحق،
واستخدم نشرًا ذريًا مع نسخة احتياطية بعد نجاح الفحوص، دون تثبيت تطبيقات نيابة عني.
```
