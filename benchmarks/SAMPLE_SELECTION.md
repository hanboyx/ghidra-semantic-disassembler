# Benchmark sample policy

The benchmark measures capabilities, not loyalty to a particular malware hash.
Real malware cases may be replaced when a stronger or more reproducible case is
available, provided the replacement keeps the declared capability coverage and
has analyst-reviewed ground truth.

## Evidence tiers

1. **Synthetic semantic fixtures** are small positive/negative unit tests for a
   single invariant. Every invariant needs at least one fixture that passes and
   one that fails.
2. **Source-controlled compiled fixtures** are the primary reproducible native
   controls. Negative fixtures measure false positives. Gated positive fixtures
   contain behavior-bearing calls but are inert by default and are never run by
   benchmark automation.
3. **External real-world samples** measure ecological validity, packing and
   compiler diversity. Binaries remain outside Git and in controlled storage.
   They supplement the first two tiers and never become the sole proof of an
   invariant.

## Replacement contract

A case that contributes to closure must:

- declare one or more `capabilities` and a `closure_profiles` membership;
- pin the complete SHA-256 of the analyzed binary;
- use `capture_provenance=native_v12_export`;
- come from a clean, recorded Git revision;
- contain analyst-reviewed behavior and assessability ground truth;
- retain raw export and sidecar hashes in controlled artifact storage.

Replaceable native capability axes currently include dropper chains,
download/execute, process injection, anti-analysis, packed-scope honesty,
function preservation, CRT noise and a benign non-MSVC control. Go adds four
negative controls and two gated positive behavior fixtures on Windows and
Linux. The three MSVC controls remain a separate false-positive axis.

## Selection guidance

Prefer cases that isolate one behavior and have clear source or manual reverse-
engineering ground truth. Add multi-behavior real malware only after isolated
fixtures pass. A larger collection is not automatically stronger: compiler,
architecture, packing and behavior diversity matter more than raw sample count.

Do not download or execute live malware as part of CI. External samples are
analyzed statically in a network-isolated disposable environment. CI uses only
source-controlled fixtures and previously captured, non-executable semantic
artifacts where licensing and security policy allow it.
