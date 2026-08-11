# FridaScope Integration

Bu bağımsız statik analiz servisi FridaScope'a isteğe bağlı bir microservice
olarak bağlanabilir. FridaScope zorunlu değildir; iki ürünün kapsamı ve veri
yaşam döngüsü ayrıdır.

## Endpoint

```http
POST /analyze
multipart/form-data: file=@sample.exe
```

Dönen JSON'un şema sürümü için `docs/SCHEMA.md`'ye bakın.

## FridaScope UI'da gösterilecek alanlar

- `analyst_workflow`: üst seviye öncelikli analiz planı
- `findings`: davranış bulguları
- `findings[].analyst_guidance`: neden önemli, breakpoint, watcher, dump, IOC beklentisi
- `behavior_chains`: call-chain / behavior-chain yönlendirmesi
- `breakpoint_candidates`: x64dbg/IDA/Frida için adresler
- `function_summaries`: şüpheli fonksiyon sıralaması
- `instructions`: semantic listing

## Önerilen UI sözlüğü

```text
Bu fonksiyona bak
Şu API'ler yüzünden önemli
Şu adrese breakpoint koy
Şu Frida watcher ile çalıştır
Şu buffer'ı dump et
Şu IOC/evidence beklenir
Call chain / behavior chain
```

## Davranış kategorileri (`behavior_hints`)

Bu servis başka bir projenin dosya adlarını üretmez. Aşağıdaki tool-neutral
kategorileri emit eder; tüketici bunları kendi watcher'larına kendisi eşler.
Eşleme tablosu tüketicide durur, burada değil.

| Behavior | behavior_hints |
|---|---|
| Dynamic API Resolution | dynamic_api_resolution |
| Crypto / Config Decode | crypto_runtime_decode |
| Process Injection | process_injection |
| Process Hollowing | process_hollowing |
| Shellcode / Unpacking | memory_activity, unpacking |
| HTTP C2 | network_http |
| Socket C2 | network_socket |
| Registry Persistence | registry_persistence |
| Anti-Debug | anti_debug |
| Screenshot/RAT | screen_capture |

## Güven notu

LOW severity bulgular yalnızca API varlığına dayanabilir. Final raporda `confidence_note` gösterilmeli ve dinamik kanıt olmadan kesin zararlı davranış olarak sunulmamalıdır.


## v0.4 integration note

FridaScope should consume the new fields in `semantic_disasm.json`: `behavior_chains[].chain_hypothesis`, `behavior_chains[].steps[].parameter_tracking`, `behavior_chains[].steps[].return_tracking`, `breakpoint_candidates[].parameter_tracking`, `breakpoint_candidates[].return_tracking`, and `ioc_function_map`. These fields should drive watcher selection, breakpoint export and IOC history mapping.

### v9 -> v10 migration

- Build breakpoints only from `findings[].evidence_calls` or
  `breakpoint_candidates`; `evidence_mentions` and `navigation_addresses` are
  navigation context and are never executable call sites.
- `executive_summary.top_behaviors` now contains rollup objects instead of
  repeated strings.
- Findings with `finding_scope: runtime_context` are compiler/runtime context
  and should be hidden from the default malware-behavior view.
