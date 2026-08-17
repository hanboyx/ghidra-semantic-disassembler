# Ghidra Semantic Disassembler

Ghidra headless motorunu kullanarak PE dosyaları için analist odaklı, ileri seviye
**statik** semantic disassembly çıktısı üreten bağımsız bir servistir. FridaScope
entegrasyonu isteğe bağlı bir tüketici katmanıdır; bu proje dynamic trace,
memory-dump ingestion veya runtime doğrulama yaptığını iddia etmez.

Bu sürümün amacı ham disassembly göstermek değil, analiste şu soruların cevabını vermektir:

- Bu fonksiyona neden bakmalıyım?
- Hangi API'ler yüzünden önemli?
- Hangi adrese breakpoint koymalıyım?
- Hangi Frida watcher ile çalıştırmalıyım?
- Hangi buffer'ı dump etmeliyim?
- Hangi IOC/evidence beklenmeli?
- Call chain / behavior chain nasıl ilerliyor?

## Çalıştırma

```bash
python3 -m pip install -r requirements.txt
```

Ghidra headless yolunu vererek backend'i başlat:

```bash
GHIDRA_HEADLESS=/opt/ghidra/support/analyzeHeadless \
GHIDRA_WORKDIR=/tmp/ghidra-semantic \
GHIDRA_OUTPUT_DIR=/tmp/ghidra-semantic-output \
python3 -m uvicorn backend.app:app --host 0.0.0.0 --port 8787
```

UI:

```text
http://127.0.0.1:8787/ui/
```

Komut satırı:

```bash
python3 runner/run_ghidra_export.py \
  --ghidra /opt/ghidra/support/analyzeHeadless \
  --sample /home/remnux/malware/day1/brbbot.exe \
  --workdir /tmp/ghidra-semantic \
  --out ~/Desktop/brbbot_semantic_disasm.json
```

For Ghidra 12.x, install the version-matched official Jython extension and keep
`# @runtime Jython` as the exporter's first line. Pin an explicit JDK 21 home;
the runner fails before importing a sample when the launcher, Java runtime, or
Jython extension is incompatible:

```powershell
python runner/run_ghidra_export.py `
  --ghidra C:\tools\ghidra_12.1.2_PUBLIC\support\analyzeHeadless.bat `
  --java-home C:\tools\jdk-21 `
  --preflight-only
```

Preflight reports `ghidra_version_below_validated_go_baseline` when an
environment is internally runnable but older than the project's Ghidra 12.1.2
Go-analysis reference. This remains a warning for non-Go compatibility; it is
not permission to interpret limited Go recovery as a clean result.
The generic environment may remain runnable for non-Go files, but a sample
with validated Go build/pclntab signals is rejected before Ghidra when the
environment is below that baseline. `--allow-unvalidated-go-environment` is an
explicit exploratory override; its output is not closure evidence.

Complete raw exports are cached by sample hash, Ghidra/JDK/Jython identity,
analyzer profile, export mode, exporter dependency tree, and telemetry-parser
hash. Enrichment always reruns, so rule changes do not require Ghidra. Partial
or corrupted exports cannot become cache hits. Use `--refresh-raw-cache` after
an intentional native refresh and omit `--workdir` unless its path contains no
dot-prefixed component; Ghidra rejects such local project paths.

## Standard export mode

The UI and runner use one predictable analysis format. Function pseudocode,
disassembly, CFG, calls, imports, strings, and the analyst workflow are exported
without a profile selector. Giant or pathological functions are guarded by
fixed size, instruction-count, per-function, and five-minute global decompiler
limits; skipped pseudocode is explicit in
`functions[].decompile_skip_reason` and `export_budget`.

Automatic exhaustive Raw P-code per instruction is disabled. High P-code is
bounded to an evidence-derived set of Entry/Main, direct API caller,
indirect-control-transfer, data-transform, and call-path context functions. A
durable core checkpoint is written before this 60-second deep pass, so an OOM or
timeout returns usable pseudocode/CFG/call data with partial coverage instead of
failing the complete analysis. Raw High P-code arrays are normalized into
compact origin/API facts and are not copied into the main semantic JSON.
Definition-site identities are preferred over transient decompiler AST IDs.
Global RAM origins and definition-site-backed stack locals may support bounded
value reuse; constants, unversioned registers, unresolved values, and detected
within-function identity collisions cannot. Shared-value rows remain explicitly
experimental static evidence and never independently raise severity.
The deep candidate ceiling scales between 96 and 256 functions with program
size. Results report coverage separately against every function and against
the prioritized candidate set, and list high-priority functions skipped by
time, operation, complexity, or selection budgets.
Thunks and compiler/runtime support are explicit exclusions and never inflate
the skipped-priority denominator.
Runner timeouts still terminate the complete Ghidra process group, preventing
orphan Java/decompiler processes from keeping a job stuck after timeout.
The API applies an independent hard watchdog over the Ghidra budget, bounded
semantic-enrichment budget, and a short cleanup grace period. Progress up to
81% denotes the Ghidra time budget, 82-90% denotes checkpoint finalization or
semantic enrichment, and 91% denotes watchdog cleanup. These values are
time-budget estimates, not claimed Ghidra completion telemetry. A runner that
survives the combined deadline is terminated TERM-to-KILL and reported as
`analysis_watchdog_timeout` instead of remaining indefinitely at 82%.
The API also supplies an append-only `runner_phases.jsonl` journal. Job status
uses its real phase when available, and failed jobs retain the phase events in
their error object before temporary artifacts are removed. Native failures
include bounded tails from the already configured Ghidra `-log` and
`-scriptlog` files.

For REMnux, start the backend with a JVM heap appropriate to the VM and a longer
analysis timeout, for example:

```bash
JAVA_TOOL_OPTIONS="-Xms512m -Xmx4g -XX:+UseG1GC" \
GHIDRA_ANALYSIS_TIMEOUT=1800 \
GHIDRA_HEADLESS=/opt/ghidra/support/analyzeHeadless \
python3 -m uvicorn backend.app:app --host 0.0.0.0 --port 8787
```

Size `-Xmx` to the VM rather than copying it blindly; 4 GiB leaves operating
room on an 8 GiB REMnux VM. Restart the backend after changing Ghidra or Java
environment variables because server preflight is cached at startup and
exposed by `/health`.

## v0.3 yeni alanlar

Çıktı şeması `SCHEMA_VERSION` sabitiyle `backend/semantic_enricher.py` içinde
tanımlıdır; güncel sürüm ve geçmişi için `docs/SCHEMA.md`. (Bu satır uzun süre
`v3` yazıyordu, kod ise `v7` üretiyordu — sürüm artık burada tekrarlanmıyor.)

Yeni alanlar:

```text
analyst_workflow
findings[].analyst_guidance
findings[].evidence_calls
behavior_chains
breakpoint_candidates[].behavior_hints
breakpoint_candidates[].dump_targets
breakpoint_candidates[].expected_iocs
function_summaries[].analyst_focus
instructions[].analyst_action
instructions[].why_important
rule_pack
observables
```

Semantic rules live in the versioned `backend/rules/default.yaml` pack rather
than engine code. Every result records the pack version and content hash.
`observables` is the schema-v10 artifact model: domains use a vendored
public-suffix snapshot, while URL, IP, email, wallet, registry path, file/PDB
path, command line, user agent, mutex and base64 records preserve all known
string-xref functions and evidence addresses. The older `iocs` field remains a
compatibility projection for domain/IP/URL consumers.

## Analist akışı

UI artık üç ana iş üretir:

1. **Guide**: Fonksiyon, API, breakpoint, Frida watcher, dump hedefi ve beklenen IOC.
2. **Chains**: Call-chain / behavior-chain ve takip rotası.
3. **Breakpoints**: x64dbg/IDA breakpoint adayları ve Frida watcher önerileri.

Örnek:

```text
Function: FUN_140002c50
Behavior: Crypto / Config Decode Candidate
Why: Windows CryptoAPI kullanıyor; config veya payload decode edebilir.
Breakpoint: CryptDecrypt call site
Behavior hint: crypto_runtime_decode
Dump: CryptDecrypt output buffer
Expected IOC: domain, URL, IP, campaign id, mutex, embedded payload
```

## FridaScope entegrasyon mantığı

Standalone servis kendi statik bulgularını ve kanıt modelini üretir. FridaScope
isterse PE dosyasını bu servise gönderip JSON çıktısını DISASSEMBLER sekmesinde
gösterebilir ve daha sonra ayrı dynamic kanıtlarla birleştirebilir. FridaScope
olmadan da CLI, API ve yerleşik UI tam olarak kullanılabilir.

## Scope and roadmap realism

- ATT&CK mappings, when added, are descriptive taxonomy only; they never raise
  finding confidence or replace address/function/parameter evidence.
- Authenticode validation requires certificate-chain, digest, timestamp and
  trust-policy handling. .NET analysis requires metadata/IL/mixed-mode support.
  Packer work requires identification, unpacking boundaries and recursive
  artifact lifecycle. These are separate engineering tracks, not one-day PE
  parsing tasks.
- Current interprocedural flow is intentionally bounded: direct static calls,
  caller argument to callee parameter ordinal, and internal return use. It is
  not whole-program symbolic execution and does not prove runtime reachability.

## Behavior benchmark

`backend.benchmark` evaluates schema-v12 result documents against analyst
behavior labels kept in `benchmarks/ground_truth.json`. Rule IDs are projected
to behavior labels separately, so splitting or renaming a rule does not rewrite
ground truth. The report enforces behavior precision/recall, runtime-noise and
duplicate ceilings, call-site-only breakpoint evidence, and the ban on trivial
constant/register shared origins. Fully and partially assessable behavior use
separate recall thresholds; partial recall is opt-in with `min_partial_recall`.
The suite rejects results whose schema differs from `required_result_schema`,
so stale analyses cannot accidentally close a benchmark run.

Closure is capability-based and aggregated across independent suites. After
producing the native, Go and MSVC reports, run:

```powershell
python benchmarks\closure_gate.py --plan benchmarks\closure-plan.json `
  --report native_behavior=benchmarks\results-v12\benchmark-report.json `
  --report clean_go=benchmarks\clean_go\artifacts\benchmark-report.json `
  --report clean_msvc=benchmarks\clean_msvc\artifacts\benchmark-report.json `
  --profile wave_closure --out benchmarks\closure-report.json
```

`native_core` requires the replaceable native capability suite plus six Go
controls. `wave_closure` additionally requires the three clean MSVC controls.
See `benchmarks/SAMPLE_SELECTION.md` for the replacement and safety policy.

```powershell
python -m backend.benchmark --ground-truth benchmarks/ground_truth.json --results-dir path/to/results
```

The repository stores hashes and expectations, not malware binaries. The three
clean MSVC controls have source, build recipe, dedicated ground truth, and a
hash-producing runner under `benchmarks/clean_msvc/`.


## v0.4 - API-aware Analyst Guidance

This version adds an `api_knowledge_base.py` layer. The UI no longer prints a generic `Inspect parameters, return value and following data/control-flow` message for every call. Only known/high-value APIs receive context-aware guidance.

New analyst-facing fields include:

- `parameter_tracking`: which API parameters to watch and why
- `return_tracking`: why the return value matters
- `chain_hypothesis`: what the behavior chain may mean
- `analyst_steps`: ordered triage/debugging workflow
- `ioc_function_map`: which function a URL/domain/IP string belongs to and nearby APIs
- `api_purpose` / `analyst_question`: why this specific API call matters

Examples:

- `VirtualAlloc`: track `dwSize`, `flProtect`, and returned base; follow writes and indirect calls into the allocated region.
- `WriteProcessMemory`: dump `lpBuffer`, track target process handle and destination address.
- `CryptDecrypt`: dump `pbData` after successful return and extract C2/config IOCs.
- `HttpSendRequest`: capture headers/body and correlate with decrypted config.

The Chains tab is now intended to be the primary analyst workflow view: hypothesis → ordered API sequence → breakpoint/action → parameters/return value to track.

## v0.5 function navigation changes

- Function cards now open a real selected-function view instead of only highlighting one address.
- The middle panel shows `Current Function`, address range, instruction count, direct API calls, internal callees and callers.
- Direct Windows/API calls are separated from internal Ghidra functions such as `FUN_...`.
- Known concatenated API export artifacts such as `CopyFileADeleteFileA` are split into separate API chips when possible.
- Function-only listing mode is activated when a function card, finding or breakpoint is clicked.

## v0.6 Evidence Model Update

This version adds an analyst-facing evidence model:

- API chips and internal function chips are separated.
- Direct API call sites, function-level API mentions, internal callees and callers are separated.
- Findings include `evidence_model`, `direct_evidence`, `inferred_evidence`, `related_evidence`, and `confidence_reason`.
- Registry persistence findings include `persistence_evidence` with registry write sites and Run/RunOnce string locations when available.
- UI panels show Direct vs Inferred evidence so analysts can distinguish confirmed function-local behavior from caller/callee inference.

## v0.7 UI change

- Inline Current Function block was removed from the listing toolbar.
- Right-click any instruction row, finding card, breakpoint card, or function card to open a contextual action menu.
- Function context now opens in a draggable/resizable popup window.
- Left-click still selects/filters depending on the card type; Shift+click on an instruction filters to its function.


## v0.8 UI shortcut

- `ESC`: clears the active function filter and returns listing mode from `Selected function only` to `Guided`. It also closes the floating Function Context window.
- Right-click menu includes `Clear function filter / ESC`.

## v0.9 UI updates

- Upload & Analyze now starts an asynchronous analysis job and shows a progress bar with current phase/progress.
- `CTRL+E` jumps to the entry point/best initial function address.
- `CTRL+G` jumps to the address typed in the search field.
- `ESC` still clears active function filters and closes the function context popup.

### Analysis service safety and lifecycle

The asynchronous service keeps completed result files on disk and returns a
`result_url`; it does not retain the full semantic JSON in the in-memory job
registry. The UI fetches that URL after completion. Jobs and result files are
expired by TTL, and old terminal jobs are capped.

Server-side limits are configurable with:

- `GHIDRA_MAX_UPLOAD_BYTES` (default 256 MiB)
- `GHIDRA_MAX_ANALYSIS_TIMEOUT` (default 3600 seconds)
- `GHIDRA_MAX_CONCURRENT_ANALYSES` (default 1)
- `GHIDRA_JOB_TTL_SECONDS` (default 3600 seconds)
- `GHIDRA_MAX_JOBS` (default 128)
- `GHIDRA_API_KEY` (optional; clients send `X-API-Key` when configured)

`POST /jobs/{job_id}/cancel` terminates the runner and its Ghidra/Java process
tree. Client-provided `ghidra_path` is rejected; configure the trusted binary
with `GHIDRA_HEADLESS` on the server. Artifact retention is disabled unless the
operator explicitly sets `GHIDRA_ALLOW_KEEP_ARTIFACTS=1`.

## v0.10 Section-aware / IDA-like Graph Update

Bu sürüm REDasm benzeri analiz-workspace yaklaşımından faydalanarak üç ana eksiği kapatır:

- **Section-aware export:** Ghidra memory block bilgileri `sections[]`, `instructions[].section`, `functions[].section`, `strings[].section`, `xrefs[].from_section/to_section` ve basic block node alanlarına eklendi.
- **User/system ayrımı:** Fonksiyonlar ve instruction satırları `code_class` ile `user_code`, `system_api`, `import_thunk`, `compiler_runtime` veya `unknown` olarak sınıflandırılır. Sol filtre panelinden user code, system/API thunk ve runtime helper görünürlüğü ayrı yönetilir.
- **IDA-like Graph View:** Graph node'ları section/code-class badge, suspicious semantic tag, entry işareti, pan/zoom/fit ve mini-map ile güçlendirildi. Listing ↔ Graph senkronizasyonu korunur.

Ek UI geliştirmeleri:

- Listing satırları artık `section | address | code_class | bytes | mnemonic | operands` düzeninde gösterilir.
- Sol tarafta **Sections** paneli eklendi; section seçimi listing aramasına bağlanır.
- Hex View artık Ghidra instruction byte alanlarından section-aware tablo üretir. Bu tam raw file hex dump değil, analiz doğruluğunu koruyan instruction-byte görünümüdür.

## v8 Analyst Path Graph + Branch Explanation Engine

Bu sürümde Call Graph ve Block Graph, ham ilişki gösteren görünümler olmaktan çıkarılıp malware analiz metodolojisine uygun yönlendirici yapılara dönüştürüldü.

### Analyst Path Graph

Call Graph artık varsayılan olarak bütün fonksiyon yığınını göstermeye çalışmaz. Bunun yerine entry/root/main adaylarından başlayarak şüpheli API ve davranış yollarını öne çıkaran `analyst_path` üretir. Hiçbir fonksiyon silinmez; `All functions/APIs` modu ile tüm graph tekrar görülebilir.

Analyst Path bir tıklama geçmişi değildir. Graph analiz başında statik CALL/JMP/API
kanıtından bir kez üretilir; node seçmek veya Function Graph içinde gezinmek bu
yapıya fonksiyon eklemez ya da çıkarmaz. Panel şu metodolojiyi görünür kılar:

1. Entry Point'ten startup/CRT zinciri üzerinden Main adayını bul.
2. Çalışmayı engelleyebilecek environment ve anti-analysis çağrılarını incele.
3. Main altındaki şüpheli davranış fonksiyonlarını ve alt çağrılarını genişlet.
4. Helper dalları ve çözümlenemeyen indirect CALL hedeflerini kapat.

İnceleme ilerlemesi yalnızca analistin açıkça **Mark reviewed** seçmesiyle artar;
bir node'u açmak otomatik olarak incelenmiş sayılmaz. Durum örnek kimliğine göre
yerel tarayıcıda saklanır ve analiz verisini harici bir servise göndermez.

Her function node şu alanlarla zenginleştirilir:

- `role`: Entry/Main candidate, Anti-analysis gate, Config/Payload decode candidate, Network/C2 candidate vb.
- `priority`: critical, high, medium, low, context.
- `reasons`: bu node'un neden önemli veya düşük öncelikli görüldüğü.
- `warnings`: possible runtime/noise uyarıları. Varsayılan gizleme yapılmaz.
- `next`: bu fonksiyondan sonra hangi fonksiyon/API yoluna gidileceği.
- `recommendation`: analistin doğrulaması gereken ana nokta.
- `analysis_phase`: entry-to-main, environment checks, core behavior veya
  supporting context sınıfı.
- `analysis_questions` / `evidence_summary`: node incelenirken kapatılması gereken
  sorular ve bu önceliğin statik kanıtları.

### Ordered Static Analysis Itinerary

`analysis_itinerary` turns the default Analyst Path into a deterministic,
numbered review route: Entry Point, proposed Main, then significant user-code
CALLs in caller order. Every step records caller/call-site, purpose, phase,
confidence, evidence, expected side effects, and a concrete analyst action.
Success, exit, and repeat edges remain explicit, so a command loop is not
misrepresented as a flat list.

The default graph is the complementary **Analysis call topology** view. It
draws real caller → callee CALL/JMP edges and therefore branches when Main or
any reviewed function invokes multiple meaningful functions. Edge labels show
the exported call site, numbered badges map nodes back to the ordered text
guide, and a bounded two-level descendant expansion exposes nested helper
branches without forcing the analyst into the full raw graph. The former
straight semantic sequence remains available as **Ordered guide (semantic)**;
it is a review order, not proof that sibling functions call one another.

The primary route filters compiler/runtime support code while keeping the raw
graph available. In particular, an MSVC stack-cookie/report-gsfailure helper is
recognized from its unwind/termination signature even when it has a generic
`FUN_*` name. Its incidental `IsDebuggerPresent` call is therefore not promoted
as the malware's first anti-analysis stage. Likewise, `GetDC` alone is not
enough evidence for a screenshot capability; a concrete transfer/readback API
such as `BitBlt`, `GetDIBits`, or `PrintWindow` is required.

### Function Control Flow Explainer

Block Graph yalnızca seçili fonksiyonun basic-block CFG yapısını gösterir. Bütün fonksiyonları tek yığın içinde göstermez. Her conditional branch node'u mümkün olduğunda insan-okunabilir açıklama ile zenginleştirilir.

### Branch Explanation Engine

Backend, aşağıdaki pattern tiplerini açıklamaya çalışır:

```asm
call IsDebuggerPresent
test eax, eax
jnz target
```

Üretilen açıklama örneği:

- API: IsDebuggerPresent
- Return: EAX/RAX
- Condition: TEST + JNZ
- Jump taken: debugger detected path
- Jump not taken: normal execution path
- Guidance: kontrollü debugging sırasında dönüş register'ını/output değerini doğrula; gerekirse non-debug değer ile normal path'i gözlemle.

Bu açıklama hem Block Graph node içinde hem de instruction inspector içinde görünür.

## v5.1 Entry Flow Function Graph UI

This build changes the reverse-engineering workspace to match an IDA-style function navigation workflow:

- Parse completion opens the Entry Point function directly in the Function Graph view.
- The center graph renders only the active function's basic-block CFG, never the whole function/call-graph pile.
- Function list stays available on the left; selecting a function changes the active Function Graph.
- Basic-block nodes display readable assembly lines.
- `call`, `jmp`, and conditional jump targets are clickable; internal function targets open as the new active function graph.
- Breadcrumb navigation tracks the analyst route, for example `Entry → start → __tmainCRTStartup → WinMain`.
- Selected instructions open explanations in the Inspector.
- Conditional branch blocks receive inline explanation hints for `cmp/test + jcc` patterns.
- Common startup/anti-analysis patterns such as `GetStartupInfoW`, `IsDebuggerPresent`, and `0x5A4D/MZ` comparisons are annotated in the graph and Inspector.
- True/false/fallthrough/jump edges are visually distinguished and a minimap remains visible.

The Call Relations tab is preserved as a whole-binary relation map, but it is no longer the default analysis surface.

## AI analysis corpus export

The Export panel can package the enriched static result as a deterministic,
model-neutral ZIP without uploading it to an AI service:

- **Compact**: priority/user-code functions plus one-hop call context and
  available normalized evidence.
- **Full Static**: every function, function-by-function pseudocode, full
  exported assembly/string/XREF streams, CFG, evidence, and call transitions.

The archive also contains PE headers, section entropy/hashes, imports/exports,
TLS callbacks, resource metadata, and bounded overlay facts. Raw embedded
payloads and host-local executable paths are excluded. It can also be generated
by CLI. See [docs/AI_CORPUS_EXPORT.md](docs/AI_CORPUS_EXPORT.md).

## Benchmark artifact contract

The behavior benchmark accepts complete semantic JSON or a
`ghidra.semantic_ai_corpus.v5` archive exported in `full` mode. FridaScope
sessions and compact corpora are intentionally rejected because they omit
instruction/P-code evidence required by invariants. See
[`docs/PR-A-MEASUREMENT-CONTRACT.md`](docs/PR-A-MEASUREMENT-CONTRACT.md) for the
frozen finding tuple, breakpoint rules, raw-capture workflow, and
`incomplete_results` contract.

PR-B output-quality deltas are generated with `benchmarks/pr_b_delta.py`.
Intentional finding-tuple changes require a reason in
[`benchmarks/golden/pr-b-delta.md`](benchmarks/golden/pr-b-delta.md); the tool
fails on unapproved changes. Migrated captures remain delta-only, while native
Ghidra export is required to measure the post-change High-P-code quota outcome.
