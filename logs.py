"""Verificações locais do sistema de logs do Wirepeek."""

import logging
import os
import tempfile
import time
from pathlib import Path

import idiomas
import wirepeek

idiomas.definir_idioma("pt")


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


def verificar_limite_alertas_por_minuto():
    with tempfile.TemporaryDirectory() as pasta:
        caminho = Path(pasta) / "wirepeek.log"
        logger = novo_logger(
            caminho, max_bytes=100000, relogio=lambda: 120.0)
        try:
            for numero in range(205):
                nivel = (wirepeek.NIVEL_ALERTA if numero % 2
                         else logging.ERROR)
                logger.log(nivel, "alerta=%s", numero)
        finally:
            fechar_logger(logger)
        linhas = caminho.read_text(encoding="utf-8").splitlines()
        resumo = "limite de alertas atingido, 6 eventos omitidos"
        return (
            len(linhas) == 200
            and any(resumo in linha for linha in linhas)
            and any("ERROR |" in linha for linha in linhas)
            and any("ALERTA |" in linha for linha in linhas))


def verificar_nivel_invalido_usa_info():
    with tempfile.TemporaryDirectory() as pasta:
        caminho = Path(pasta) / "wirepeek.log"
        nome = f"wirepeek.nivel-invalido.{id(caminho)}"
        logger = logging.getLogger(nome)
        anterior = os.environ.get("WIREPEEK_LOG_LEVEL")
        os.environ["WIREPEEK_LOG_LEVEL"] = "INVALIDO"
        try:
            wirepeek.configurar_logging(
                caminho=caminho, logger_obj=logger, relogio=lambda: 120.0)
            logger.info("evento de INFO")
        finally:
            fechar_logger(logger)
            if anterior is None:
                os.environ.pop("WIREPEEK_LOG_LEVEL", None)
            else:
                os.environ["WIREPEEK_LOG_LEVEL"] = anterior
        conteudo = caminho.read_text(encoding="utf-8")
        return (
            "WIREPEEK_LOG_LEVEL inválido; usando INFO" in conteudo
            and "evento de INFO" in conteudo)


def verificar_pasta_sem_escrita_nao_interrompe():
    with tempfile.TemporaryDirectory() as pasta:
        bloqueio = Path(pasta) / "nao-e-pasta"
        bloqueio.write_text("arquivo", encoding="utf-8")
        caminho = bloqueio / "wirepeek.log"
        nome = f"wirepeek.sem-pasta.{id(caminho)}"
        logger = logging.getLogger(nome)
        wirepeek.configurar_logging(
            caminho=caminho, logger_obj=logger, nivel="INFO")
        handlers = list(logger.handlers)
        try:
            logger.info("continua")
            return (
                len(handlers) == 1
                and isinstance(handlers[0], logging.NullHandler)
                and "sem log em arquivo" in wirepeek.AVISO_CONFIGURACAO_LOG)
        finally:
            fechar_logger(logger)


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
        verificar("alertas têm cota própria e resumo de omitidos",
                  verificar_limite_alertas_por_minuto),
        verificar("nível de log inválido usa INFO com aviso",
                  verificar_nivel_invalido_usa_info),
        verificar("pasta de logs indisponível não interrompe",
                  verificar_pasta_sem_escrita_nao_interrompe),
        verificar("arquivo de log rotaciona e cria backup", verificar_rotacao),
        verificar("erro registra traceback completo em uma linha",
                  verificar_traceback_em_uma_linha),
    ]
    return all(resultados)


if __name__ == "__main__":
    raise SystemExit(0 if main() else 1)
