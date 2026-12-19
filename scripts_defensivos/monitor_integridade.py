#!/usr/bin/env python3
"""
Monitor de Integridade de Arquivos (FIM - File Integrity Monitor) Defensivo.

Objetivo educacional:
    Demonstrar como equipes de Blue Team / SOC detectam alterações indevidas
    em arquivos (como indícios comportamentais de ransomware) utilizando hashes
    criptográficos SHA-256 comparados contra uma linha de base (baseline) confiável.

Utiliza exclusivamente a biblioteca padrão do Python 3.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DIR = REPO_ROOT / "arquivos_monitorados"
DEFAULT_BASELINE = REPO_ROOT / "baseline_hashes.json"
BUFFER_SIZE = 65536


def calcular_sha256(caminho: Path) -> str:
    """Calcula o hash SHA-256 de um arquivo em blocos."""
    digest = hashlib.sha256()
    with caminho.open("rb") as arquivo:
        while True:
            bloco = arquivo.read(BUFFER_SIZE)
            if not bloco:
                break
            digest.update(bloco)
    return digest.hexdigest()


def mapear_arquivos(diretorio: Path, arquivo_baseline: Path) -> dict[str, dict[str, object]]:
    """Coleta hash SHA-256 e tamanho de todos os arquivos do diretório monitorado."""
    registros: dict[str, dict[str, object]] = {}
    baseline_resolvido = arquivo_baseline.resolve()

    for item in sorted(diretorio.rglob("*")):
        if not item.is_file():
            continue
        if item.resolve() == baseline_resolvido:
            continue

        relativo = item.relative_to(diretorio).as_posix()
        registros[relativo] = {
            "sha256": calcular_sha256(item),
            "tamanho_bytes": item.stat().st_size,
        }
    return registros


def inicializar_baseline(diretorio: Path, arquivo_baseline: Path) -> int:
    """Cria e grava o arquivo JSON com a linha de base de hashes SHA-256."""
    if not diretorio.exists() or not diretorio.is_dir():
        print(f"[ERRO] Diretório monitorado não encontrado: {diretorio}", file=sys.stderr)
        return 1

    arquivos = mapear_arquivos(diretorio, arquivo_baseline)
    payload = {
        "gerado_em_utc": datetime.now(timezone.utc).isoformat(),
        "diretorio_monitorado": str(diretorio.resolve()),
        "algoritmo": "SHA-256",
        "total_arquivos": len(arquivos),
        "arquivos": arquivos,
    }

    arquivo_baseline.parent.mkdir(parents=True, exist_ok=True)
    arquivo_baseline.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"[OK] Baseline inicializado com sucesso!")
    print(f"     Diretório: {diretorio}")
    print(f"     Arquivo de baseline: {arquivo_baseline}")
    print(f"     Arquivos registrados: {len(arquivos)}")
    for nome, meta in arquivos.items():
        print(f"     - {nome} ({meta['tamanho_bytes']} bytes) | {str(meta['sha256'])[:16]}...")
    return 0


def verificar_integridade(diretorio: Path, arquivo_baseline: Path) -> int:
    """Compara o estado atual do diretório contra a baseline SHA-256 salva."""
    if not arquivo_baseline.exists():
        print(
            f"[ERRO] Baseline não encontrado em: {arquivo_baseline}\n"
            "       Execute primeiro com --init para gerar a linha de base.",
            file=sys.stderr,
        )
        return 1

    if not diretorio.exists() or not diretorio.is_dir():
        print(f"[ERRO] Diretório monitorado não encontrado: {diretorio}", file=sys.stderr)
        return 1

    dados_baseline = json.loads(arquivo_baseline.read_text(encoding="utf-8"))
    esperado: dict[str, dict[str, object]] = dados_baseline.get("arquivos", {})
    atual = mapear_arquivos(diretorio, arquivo_baseline)

    modificados: list[tuple[str, str, str]] = []
    removidos: list[str] = []
    adicionados: list[str] = []

    for nome, meta_esperada in esperado.items():
        if nome not in atual:
            removidos.append(nome)
        elif atual[nome]["sha256"] != meta_esperada["sha256"]:
            modificados.append(
                (nome, str(meta_esperada["sha256"]), str(atual[nome]["sha256"]))
            )

    for nome in atual:
        if nome not in esperado:
            adicionados.append(nome)

    print("=== Relatório de Verificação de Integridade (FIM) ===")
    print(f"Diretório verificado : {diretorio}")
    print(f"Baseline gerado em   : {dados_baseline.get('gerado_em_utc', 'N/A')}")
    print(f"Arquivos na baseline : {len(esperado)} | Arquivos atuais: {len(atual)}\n")

    if not modificados and not removidos and not adicionados:
        print("[OK] Nenhuma alteração detectada. Todos os arquivos estão íntegros!")
        return 0

    if modificados:
        print(f"[ALERTA] Arquivos MODIFICADOS ({len(modificados)}):")
        for nome, hash_antigo, hash_novo in modificados:
            print(f"  * {nome}")
            print(f"      esperado: {hash_antigo}")
            print(f"      atual   : {hash_novo}")

    if removidos:
        print(f"[ALERTA] Arquivos REMOVIDOS ({len(removidos)}):")
        for nome in removidos:
            print(f"  * {nome}")

    if adicionados:
        print(f"[AVISO] Arquivos ADICIONADOS ({len(adicionados)}):")
        for nome in adicionados:
            print(f"  * {nome}")

    impacto_em_massa = len(modificados) + len(removidos)
    if impacto_em_massa >= 2:
        print(
            "\n[CRÍTICO] ALERTA DE MODIFICAÇÃO EM MASSA!\n"
            f"          {impacto_em_massa} arquivos foram modificados ou removidos simultaneamente.\n"
            "          Comportamento compatível com possível atividade de ransomware ou exclusão indevida.\n"
            "          Ação recomendada: isolar o host da rede, preservar logs e acionar resposta a incidentes."
        )

    return 2


def construir_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Monitor de Integridade de Arquivos (FIM) defensivo baseado em SHA-256."
    )
    grupo = parser.add_mutually_exclusive_group(required=True)
    grupo.add_argument(
        "--init",
        action="store_true",
        help="Gera a linha de base (baseline) com os hashes SHA-256 atuais.",
    )
    grupo.add_argument(
        "--check",
        action="store_true",
        help="Compara os arquivos atuais com a linha de base salva.",
    )
    parser.add_argument(
        "--dir",
        type=Path,
        default=DEFAULT_DIR,
        help=f"Diretório a monitorar (padrão: {DEFAULT_DIR}).",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=DEFAULT_BASELINE,
        help=f"Caminho do arquivo JSON de baseline (padrão: {DEFAULT_BASELINE}).",
    )
    return parser


def main() -> int:
    parser = construir_parser()
    args = parser.parse_args()

    if args.init:
        return inicializar_baseline(args.dir, args.baseline)
    return verificar_integridade(args.dir, args.baseline)


if __name__ == "__main__":
    raise SystemExit(main())
