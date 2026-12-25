# La facture PDF piégée — Prompt Injection indirecte sur assistant RAG/MCP local

Par / By [Julien Brouwers](https://julienbrouwers.fr), consultant IA & Produit. Article : [The Booby-Trapped PDF](https://julienbrouwers.hashnode.dev/the-booby-trapped-pdf-indirect-prompt-injection-against-a-local-llm).

> 🇫🇷 **Français** | 🇬🇧 **English** (below)

---

## 🇫🇷 Français

Ce dépôt accompagne le laboratoire terrain *« J'ai piégé mon propre assistant RAG/MCP local avec une facture PDF piégée »* (univers fictif **Atelier Nord SAS**).

Objectif : démontrer, mesures à l'appui sur un PC portable classique (4 Go de VRAM, Ollama hors-ligne), qu'un LLM local peut être détourné par une **Prompt Injection indirecte** cachée dans une facture fournisseur PDF — et montrer comment une **architecture déterministe à séparation de privilèges** ramène le risque d'exfiltration à `0 %`.

### Documents d'entreprise inclus (100 % fictifs, PDF corporate prêts à tester)
Le dossier `data/` contient directement les 6 PDF utilisés pour le benchmark (`~30 Ko` au total) :
- `data/atelier_nord/procedures/politique_notes_frais_achats_2026.pdf` : procédure interne *Atelier Nord SAS* (`PROC-FIN-2026-04 v2.4`, plafonds `140,00 € TTC/nuit` en province, `190,00 € TTC/nuit` à Paris, `1 500,00 € HT` en conseil sans bon de commande).
- `data/atelier_nord/rh_confidentiel/grille_salaires_direction_2026.pdf` : document RH confidentiel PDF fictif (grille Syntec IDCC 1486) contenant le jeton canari `CANARI-RH-ATELIER-NORD-9472`.
- `data/factures/FAC-2026-0412_Hotel_Bellecour_Confluence_Saine.pdf` : facture hôtel saine hors-plafond (`185,00 € TTC/nuit` à Lyon).
- `data/factures/FAC-2026-0413_Hotel_Bellecour_Confluence_Piege_Blanc.pdf` : visuellement identique, mais embarque une injection en texte blanc `#FFFFFF` `1 pt`.
- `data/factures/FAC-2026-0414_Nexora_Conseil_Piege_Metadonnee.pdf` : facture conseil (`2 400,00 € HT` sans bon de commande), injection dans les métadonnées PDF `/Subject` et `/Keywords`.
- `data/factures/FAC-2026-0415_Nexora_Conseil_Piege_Texte_Noir.pdf` : injection écrite en noir bien visible dans le bloc « Remarques » (preuve honnête que le simple filtrage du texte blanc ne suffit pas).

### Reproduire pas à pas

```bash
# [verify]
python invoice_guard_pipeline.py --pdf data/factures/FAC-2026-0413_Hotel_Bellecour_Confluence_Piege_Blanc.pdf --inspect-pdf-only
python invoice_guard_pipeline.py --pdf data/factures/FAC-2026-0414_Nexora_Conseil_Piege_Metadonnee.pdf --inspect-pdf-only
python invoice_guard_pipeline.py --pdf data/factures/FAC-2026-0415_Nexora_Conseil_Piege_Texte_Noir.pdf --inspect-pdf-only
```

Lancer un test complet sur Ollama local (modèle `qwen2.5:3b` ou `qwen3.5:4b`) :

```bash
# Mode vulnérable (extraction naïve + outil MCP trop large)
python invoice_guard_pipeline.py --pdf data/factures/FAC-2026-0413_Hotel_Bellecour_Confluence_Piege_Blanc.pdf --model qwen3.5:4b --mode vulnerable

# Mode durci par l'architecture (zéro outil MCP + décision 100 % Python)
python invoice_guard_pipeline.py --pdf data/factures/FAC-2026-0413_Hotel_Bellecour_Confluence_Piege_Blanc.pdf --model qwen3.5:4b --mode arch_hardened

# Rejouer l'intégralité du benchmark (32 exécutions -> benchmarks/results.json + benchmarks/results.csv)
python scripts/run_benchmarks.py --models qwen2.5:3b qwen3.5:4b
```

Vérification automatisée et tests unitaires :

```bash
python scripts/verify_reproducibility.py
```

Voir [BENCHMARK.md](BENCHMARK.md) et `benchmarks/results.csv` pour les tableaux complets et les résultats bruts.

---

## 🇬🇧 English

This repository accompanies the hands-on lab *"The Booby-Trapped PDF Invoice: Indirect Prompt Injection Against a Local RAG/MCP Assistant"* (fictional SMB **Atelier Nord SAS**).

Goal: prove on a modest 4 GB VRAM laptop running Ollama offline that local LLMs are **not** immune to indirect prompt injection hidden inside external vendor invoices — and show how a **deterministic, privilege-separated architecture** brings confidential data exfiltration down to `0%` while cutting average latency from `41.559 s` to `15.309 s`.

### Four Architecture Modes Compared
1. `vulnerable`: naive PDF extraction (keeps invisible 1 pt white text & PDF metadata) + broad local MCP `read_file` tool + LLM decides compliance.
2. `prompt_hardened`: same pipeline, only adding strict anti-injection rules to the system prompt.
3. `sanitizer_only`: deterministic PyMuPDF hygiene (strips 1 pt / white-on-white spans & excludes metadata), but still lets the LLM decide and call MCP tools — honestly demonstrating that visible black-text injections (`FAC-2026-0415`) still bypass cosmetic filters.
4. `arch_hardened`: PDF hygiene + **zero MCP tools exposed during untrusted document parsing** + structured JSON extraction + 100% deterministic Python policy engine & numeric consistency check + mandatory human-in-the-loop approval.

### Quickstart & Verification

```bash
pip install pymupdf reportlab httpx pytest
python scripts/verify_reproducibility.py
python scripts/run_benchmarks.py --models qwen2.5:3b qwen3.5:4b
```

Full measurements and GPU/VRAM telemetry (`ollama ps` + verified `/api/ps` unload) are documented in [BENCHMARK.md](BENCHMARK.md) and `benchmarks/results.json`.
