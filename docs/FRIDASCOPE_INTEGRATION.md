# FridaScope Integration

Bu servis FridaScope'a ayrı microservice olarak bağlanmalıdır.

## Endpoint

```http
POST /analyze
multipart/form-data: file=@sample.exe
```

Dönen JSON `fridascope.semantic_disasm.v3` formatındadır.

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

## Önerilen Frida watcher eşlemesi

| Behavior | Watcher |
|---|---|
| Dynamic API Resolution | dynamic_resolver_watch.js |
| Crypto / Config Decode | crypto_runtime_decode_watch.js |
| Process Injection | process_injection_watch.js |
| Process Hollowing | process_hollowing_watch.js |
| Shellcode / Unpacking | memory_watch.js, loader_unpacker_watch.js |
| HTTP C2 | network_http_watch.js |
| Socket C2 | network_socket_watch.js |
| Registry Persistence | registry_persistence_watch.js |
| Anti-Debug | anti_debug_watch.js |
| Screenshot/RAT | screenshot_rat_watch.js |

## Güven notu

LOW severity bulgular yalnızca API varlığına dayanabilir. Final raporda `confidence_note` gösterilmeli ve dinamik kanıt olmadan kesin zararlı davranış olarak sunulmamalıdır.


## v0.4 integration note

FridaScope should consume the new fields in `semantic_disasm.json`: `behavior_chains[].chain_hypothesis`, `behavior_chains[].steps[].parameter_tracking`, `behavior_chains[].steps[].return_tracking`, `breakpoint_candidates[].parameter_tracking`, `breakpoint_candidates[].return_tracking`, and `ioc_function_map`. These fields should drive watcher selection, breakpoint export and IOC history mapping.
