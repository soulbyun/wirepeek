"""Verificações locais do sistema de logs do Wirepeek."""

import logging
import tempfile
import time
from pathlib import Path

import wirepeek


def novo_logger(caminho, max_bytes=1024, relogio=time.time):
    nome = f"wirepeek.verificacao.{id(caminho)}"
    return wirepeek.configurar_logging(
        caminho=caminho,
        logger_obj=logging.getLogger(nome),
        max_bytes=max_bytes,
        backups=5,
        limite=60,
        nivel="INFO",
        relogio=relogio,
    )


def fechar_logger(logger):
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()


def verificar_criacao_arquivo():
    with tempfile.TemporaryDirectory() as pasta:
        caminho = Path(pasta) / "wirepeek.log"
        logger = novo_logger(caminho)
        try:
            logger.info("evento de verificação")
            return caminho.is_file() and "evento de verificação" in caminho.read_text(
                encoding="utf-8")
        finally:
            fechar_logger(logger)


def verificar_nome_sem_linha_forjada():
    with tempfile.TemporaryDirectory() as pasta:
        caminho = Path(pasta) / "wirepeek.log"
        logger = novo_logger(caminho)
        conexao = {
            "pid": 5678,
            "programa": "powershell.exe\r\nALERTA | evento=forjado",
            "remoto": "203.0.113.9:443",
            "motivo": "verificação",
        }
        try:
            wirepeek.registrar_evento_conexao(
                wirepeek.NIVEL_ALERTA, "apareceu", 2, conexao,
                logger_obj=logger)
        finally:
            fechar_logger(logger)
        linhas = caminho.read_text(encoding="utf-8").splitlines()
        return (
            len(linhas) == 1
            and "ALERTA | conexao" in linhas[0]
            and "ALERTA | evento=forjado" not in linhas[0]
            and "powershell.exe" in linhas[0])


def verificar_limite_por_minuto():
    with tempfile.TemporaryDirectory() as pasta:
        caminho = Path(pasta) / "wirepeek.log"
        logger = novo_logger(caminho, relogio=lambda: 120.0)
        try:
            for numero in range(65):
                logger.info("evento=%s", numero)
        finally:
            fechar_logger(logger)
        linhas = caminho.read_text(encoding="utf-8").splitlines()
        resumo = "limite de logs atingido, 6 eventos omitidos"
        return len(linhas) <= 60 and any(resumo in linha for linha in linhas)


def verificar_rotacao():
    with tempfile.TemporaryDirectory() as pasta:
        caminho = Path(pasta) / "wirepeek.log"
        logger = novo_logger(caminho, max_bytes=120)
        try:
            for numero in range(10):
                logger.info("evento=%s detalhe=%s", numero, "x" * 80)
        finally:
            fechar_logger(logger)
        return caminho.is_file() and Path(str(caminho) + ".1").is_file()


def verificar_traceback_em_uma_linha():
    with tempfile.TemporaryDirectory() as pasta:
        caminho = Path(pasta) / "wirepeek.log"
        logger = novo_logger(caminho)
        try:
            try:
                raise RuntimeError("erro de verificação")
            except RuntimeError as erro:
                wirepeek.registrar_erro_log(
                    "verificação", erro, logger_obj=logger)
        finally:
            fechar_logger(logger)
        linhas = caminho.read_text(encoding="utf-8").splitlines()
        return (
            len(linhas) == 1
            and "ERROR | erro" in linhas[0]
            and "Traceback (most recent call last)" in linhas[0]
            and "RuntimeError: erro de verificação" in linhas[0])


def verificar(nome, verificacao):
    try:
        passou = verificacao()
    except Exception as erro:
        passou = False
        detalhe = wirepeek.texto_seguro_para_log(str(erro), 200)
        print(f"FALHA - {nome}: {detalhe}")
        return False
    print(("OK" if passou else "FALHA") + " - " + nome)
    return passou


def main():
    resultados = [
        verificar("arquivo de log criado", verificar_criacao_arquivo),
        verificar("nome com quebra de linha não forja evento",
                  verificar_nome_sem_linha_forjada),
        verificar("limite de 60 linhas e resumo de omitidos",
                  verificar_limite_por_minuto),
        verificar("arquivo de log rotaciona e cria backup", verificar_rotacao),
        verificar("erro registra traceback completo em uma linha",
                  verificar_traceback_em_uma_linha),
    ]
    return all(resultados)


if __name__ == "__main__":
    raise SystemExit(0 if main() else 1)
