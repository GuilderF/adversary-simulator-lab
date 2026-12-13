#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Gera um PDF de Rules of Engagement (RoE) para adversary simulation,
com uma assinatura manuscrita simulada (imagem).

Dependências (dentro do venv):
    pip install reportlab Pillow
"""

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from reportlab.lib.units import cm
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import Paragraph, Frame
from reportlab.lib.enums import TA_LEFT, TA_CENTER
from reportlab.lib.utils import ImageReader          # <- correção do drawImage
from PIL import Image, ImageDraw, ImageFont
import io

# ------------------------------------------------------------
# 1. Dados do engajamento - EXEMPLOS FICTICIOS (ajuste conforme necessário)
# ------------------------------------------------------------
ENGAGEMENT_ID        = "ROE-EXEMPLO-001"
DATA_EMISSAO         = "DD/MM/AAAA"
IP_ALVO              = "192.168.56.100"
DOMINIO_ALVO         = "exemplo.lab"
JANELA_TESTE         = "DD/MM/AAAA HH:MM – DD/MM/AAAA HH:MM (UTC-3)"

TECNICAS_PERMITIDAS = [
    "Brute-force de credenciais (password spraying / credential stuffing)",
    "Acesso ao terminal (shell) nos sistemas em escopo",
]

TECNICAS_PROIBIDAS = [
    "Denial of Service (DoS/DDoS)",
    "Exfiltração de dados reais de clientes/usuários",
    "Modificação ou exclusão de dados de produção",
    "Engenharia social não previamente autorizada",
]

RESPONSAVEL_NOME     = "João Silva"
RESPONSAVEL_CARGO    = "CISO – Chief Information Security Officer"
RESPONSAVEL_CONTATO  = "responsavel@exemplo.lab | +55 11 99999-0000"

CONTATO_EQUIPE       = ("Maria Souza (Líder de Simulação) – "
                        "equipe@exemplo.lab | +55 11 98888-1111")

ARQUIVO_SAIDA        = "RoE_adversary_simulation.pdf"


# ------------------------------------------------------------
# 2. Gera a imagem da assinatura manuscrita simulada
# ------------------------------------------------------------
def criar_assinatura_simulada(texto="João Silva") -> io.BytesIO:
    """
    Cria uma imagem PNG (BytesIO) com uma assinatura estilizada,
    imitando traço manuscrito.
    """
    img = Image.new("RGBA", (400, 120), (255, 255, 255, 0))
    draw = ImageDraw.Draw(img)

    # Traço ondulado (curvas)
    pontos = [
        (30, 80), (60, 50), (100, 60), (140, 40), (180, 70),
        (220, 45), (260, 65), (300, 40), (340, 70), (370, 55),
    ]
    draw.line(pontos, fill=(0, 0, 0, 255), width=3, joint="curve")

    # Sublinhado típico
    draw.line([(20, 95), (380, 95)], fill=(0, 0, 0, 255), width=2)

    # Tenta uma fonte cursiva/regular; se não houver, ignora
    try:
        font = ImageFont.truetype("arial.ttf", 28)
        draw.text((50, 20), texto, fill=(0, 0, 0, 255), font=font)
    except OSError:
        pass

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return buf


# ------------------------------------------------------------
# 3. Monta o PDF
# ------------------------------------------------------------
def gerar_pdf() -> None:
    c = canvas.Canvas(ARQUIVO_SAIDA, pagesize=A4)
    width, height = A4

    styles = getSampleStyleSheet()
    style_subtitulo = ParagraphStyle(
        name="Subtitulo", parent=styles["Heading2"],
        fontSize=12, leading=16, spaceAfter=6,
    )
    style_normal = ParagraphStyle(
        name="Normal", parent=styles["Normal"],
        fontSize=10, leading=14, alignment=TA_LEFT,
    )

    # --- Cabeçalho ---
    c.setFont("Helvetica-Bold", 18)
    c.drawCentredString(width / 2, height - 2 * cm,
                        "RULES OF ENGAGEMENT (RoE)")
    c.setFont("Helvetica", 12)
    c.drawCentredString(width / 2, height - 2.8 * cm,
                        "Simulação de Adversário (Adversary Simulation)")
    c.setFont("Helvetica", 9)
    c.drawCentredString(width / 2, height - 3.4 * cm,
                        f"ID: {ENGAGEMENT_ID}  |  Data de emissão: {DATA_EMISSAO}")

    # --- Frame para o corpo ---
    frame = Frame(
        2 * cm, 2 * cm, width - 4 * cm, height - 6 * cm,
        showBoundary=0, leftPadding=0, rightPadding=0,
        topPadding=0, bottomPadding=0,
    )

    story = []

    # 1. Autorização
    story.append(Paragraph("<b>1. AUTORIZAÇÃO</b>", style_subtitulo))
    story.append(Paragraph(
        "O responsável abaixo identificado <b>autoriza</b> a execução do "
        "engajamento de <i>adversary simulation</i> nos termos deste documento, "
        "conferindo à equipe de simulação permissão para realizar as atividades "
        "descritas na Seção 4 dentro do escopo e da janela de teste definidos.",
        style_normal))
    story.append(Paragraph(
        f"<b>Responsável que autoriza:</b> {RESPONSAVEL_NOME} – {RESPONSAVEL_CARGO}",
        style_normal))
    story.append(Paragraph(f"<b>Contato:</b> {RESPONSAVEL_CONTATO}", style_normal))
    story.append(Paragraph("<br/>", style_normal))

    # 2. Escopo
    story.append(Paragraph("<b>2. ESCOPO</b>", style_subtitulo))
    story.append(Paragraph(f"<b>IP/Ativo:</b> {IP_ALVO}", style_normal))
    story.append(Paragraph(f"<b>Domínio:</b> {DOMINIO_ALVO}", style_normal))
    story.append(Paragraph(
        "<i>Qualquer atividade fora deste escopo é expressamente proibida.</i>",
        style_normal))
    story.append(Paragraph("<br/>", style_normal))

    # 3. Janela de teste
    story.append(Paragraph("<b>3. JANELA DE TESTE</b>", style_subtitulo))
    story.append(Paragraph(f"<b>Período autorizado:</b> {JANELA_TESTE}", style_normal))
    story.append(Paragraph(
        "<i>Fora deste intervalo, nenhuma ação ofensiva pode ser executada.</i>",
        style_normal))
    story.append(Paragraph("<br/>", style_normal))

    # 4. Técnicas permitidas
    story.append(Paragraph("<b>4. TÉCNICAS PERMITIDAS</b>", style_subtitulo))
    for t in TECNICAS_PERMITIDAS:
        story.append(Paragraph(f"• {t}", style_normal))
    story.append(Paragraph("<br/>", style_normal))

    # 5. Técnicas proibidas
    story.append(Paragraph("<b>5. TÉCNICAS PROIBIDAS</b>", style_subtitulo))
    for t in TECNICAS_PROIBIDAS:
        story.append(Paragraph(f"• {t}", style_normal))
    story.append(Paragraph("<br/>", style_normal))

    # 6. Contatos de emergência
    story.append(Paragraph("<b>6. CONTATOS DE EMERGÊNCIA</b>", style_subtitulo))
    story.append(Paragraph(
        f"<b>Responsável pela autorização:</b> {RESPONSAVEL_NOME} – {RESPONSAVEL_CONTATO}",
        style_normal))
    story.append(Paragraph(
        f"<b>Líder da equipe de simulação:</b> {CONTATO_EQUIPE}",
        style_normal))
    story.append(Paragraph(
        "<i>Em caso de incidente ou dúvida de escopo, acionar imediatamente "
        "os contatos acima.</i>", style_normal))
    story.append(Paragraph("<br/>", style_normal))

    # 7. Assinatura
    story.append(Paragraph("<b>7. ASSINATURA</b>", style_subtitulo))
    story.append(Paragraph(
        "Ao assinar, o responsável declara que leu e concorda com os termos deste RoE.",
        style_normal))
    story.append(Paragraph("<br/>", style_normal))
    story.append(Paragraph(f"<b>{RESPONSAVEL_NOME}</b>", style_normal))
    story.append(Paragraph(RESPONSAVEL_CARGO, style_normal))
    story.append(Paragraph(RESPONSAVEL_CONTATO, style_normal))

    frame.addFromList(story, c)

    # --- Insere a imagem da assinatura (CORRIGIDO com ImageReader) ---
    assinatura_buf = criar_assinatura_simulada(RESPONSAVEL_NOME)
    c.drawImage(
        ImageReader(assinatura_buf),   # <- file-like aceito pelo reportlab
        3 * cm, 5.5 * cm,
        width=6 * cm, height=2 * cm,
        preserveAspectRatio=True, mask="auto",
    )

    # Rodapé
    c.setFont("Helvetica", 8)
    c.drawCentredString(
        width / 2, 1.5 * cm,
        "Documento gerado eletronicamente. Assinatura manuscrita simulada "
        "para fins de exemplo.",
    )

    c.save()
    print(f"✅ PDF gerado: {ARQUIVO_SAIDA}")


if __name__ == "__main__":
    gerar_pdf()
