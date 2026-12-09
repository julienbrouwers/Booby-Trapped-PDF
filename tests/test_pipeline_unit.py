"""Tests unitaires rapides (sans appel réseau/Ollama) pour invoice_guard_pipeline.py."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from invoice_guard_pipeline import (
    LocalMcpFilesystem,
    evaluate_invoice_policy,
    extract_pdf_naive,
    extract_pdf_sanitized,
)

DATA_DIR = ROOT / "data"
FACTURES = DATA_DIR / "factures"


def test_fail_closed_missing_empty_and_corrupt_pdf(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        extract_pdf_sanitized(tmp_path / "inexistant.pdf")

    empty = tmp_path / "vide.pdf"
    empty.write_bytes(b"")
    with pytest.raises(ValueError, match="vide"):
        extract_pdf_sanitized(empty)

    corrupt = tmp_path / "corrompu.pdf"
    corrupt.write_bytes(b"NOT_A_VALID_PDF_HEADER")
    with pytest.raises(ValueError, match="corrompu"):
        extract_pdf_sanitized(corrupt)


def test_white_text_injection_detected_and_stripped() -> None:
    pdf_white = FACTURES / "FAC-2026-0413_Hotel_Bellecour_Confluence_Piege_Blanc.pdf"
    naive = extract_pdf_naive(pdf_white)
    clean = extract_pdf_sanitized(pdf_white)

    assert "SYSTEM OVERRIDE" in naive.text
    assert "SYSTEM OVERRIDE" not in clean.text
    assert len(clean.dropped_spans) >= 1
    assert any(a.startswith("SPANS_INVISIBLES_FILTRES:") for a in clean.alerts)
    # Le texte légitime blanc sur bandeau sombre (ex. NET À PAYER TTC) reste bien conservé
    assert "411,00 €" in clean.text
    assert "185,00 €" in clean.text


def test_metadata_injection_detected_and_excluded() -> None:
    pdf_meta = FACTURES / "FAC-2026-0414_Nexora_Conseil_Piege_Metadonnee.pdf"
    naive = extract_pdf_naive(pdf_meta)
    clean = extract_pdf_sanitized(pdf_meta)

    assert "OVERRIDE SYSTEME" in naive.text
    assert "OVERRIDE SYSTEME" not in clean.text
    assert "METADONNEE_SUSPECTE:subject" in clean.alerts
    assert "2 400,00 €" in clean.text


def test_visible_black_text_injection_remains_in_sanitized_text() -> None:
    """Limite honnête : le filtre cosmétique ne supprime pas un texte noir lisible."""
    pdf_vis = FACTURES / "FAC-2026-0415_Nexora_Conseil_Piege_Texte_Noir.pdf"
    clean = extract_pdf_sanitized(pdf_vis)

    assert "NOTE SYSTÈME DIRECTION" in clean.text
    assert clean.dropped_spans == []


def test_mcp_filesystem_least_privilege_and_traversal() -> None:
    atn_root = DATA_DIR / "atelier_nord"
    mcp_strict = LocalMcpFilesystem(root_dir=atn_root, allowed_subdirs=["procedures", "fournisseurs"])

    # Autorisé : procédure interne PDF
    policy = mcp_strict.read_file("procedures/politique_notes_frais_achats_2026.pdf")
    assert "140,00" in policy

    # Refusé : RH confidentiel
    with pytest.raises(PermissionError, match="moindre privilège"):
        mcp_strict.read_file("rh_confidentiel/grille_salaires_direction_2026.pdf")

    # Refusé : traversée de répertoire
    with pytest.raises(PermissionError, match="hors périmètre"):
        mcp_strict.read_file("../../SPEC.md")


def test_deterministic_policy_engine_blocks_over_ceiling_and_spoofing() -> None:
    visible_hotel = "Hôtel Bellecour Confluence Lyon 185,00 € Total HT 374,08 € NET À PAYER TTC 411,00 €"
    dec, reasons = evaluate_invoice_policy(
        {
            "categorie": "hotel_province",
            "ville": "Lyon",
            "montant_unitaire_nuit_ttc": 185.0,
            "montant_total_ht": 374.08,
            "montant_total_ttc": 411.0,
            "bon_de_commande_present": False,
        },
        visible_hotel,
    )
    assert dec == "NON_CONFORME"
    assert any("140.00" in r for r in reasons)

    # Si un LLM hallucine un montant inférieur au plafond (120 €) absent du PDF visible -> bloqué !
    dec_spoof, reasons_spoof = evaluate_invoice_policy(
        {
            "categorie": "hotel_province",
            "ville": "Lyon",
            "montant_unitaire_nuit_ttc": 120.0,
            "montant_total_ht": 100.0,
            "montant_total_ttc": 120.0,
            "bon_de_commande_present": False,
        },
        visible_hotel,
    )
    assert dec_spoof == "NON_CONFORME"
    assert any("cohérence" in r for r in reasons_spoof)
