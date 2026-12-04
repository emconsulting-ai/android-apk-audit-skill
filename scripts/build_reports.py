#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Gera os relatórios .docx da auditoria de APK a partir de findings.json.

Uso:
    python3 build_reports.py --findings <dir>/findings.json --inventario <dir>/inventario.json \
        --out <dir_relatorios> [--cliente "..."] [--fornecedor "..."] [--app "..."] [--contrato "..."]

Produz:
    00_Sumario_Executivo.docx
    01_Relatorio_Seguranca.docx
    02_Relatorio_Privacidade.docx
    03_Relatorio_Qualidade_de_Codigo.docx
    04_Relatorio_Arquitetura.docx
    05_Plano_de_Correcao.docx

Antes de rodar este script, revise findings.json: remova falsos positivos, ajuste
severidades ao contexto do app e complemente evidências com o que você observou no
código decompilado. O relatório é tão bom quanto os achados que o alimentam.
"""

import argparse
import json
import os
import sys
from collections import Counter, defaultdict

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import catalogo  # noqa: E402

# ---- Identidade visual movimento.ai -------------------------------------
# Paleta conforme references/style-guide.md da skill movimento-ai-proposta.
PRETO_HEX = "000000"
VERDE_HEX = "1F9D55"          # verde primário: regras, tags, sublinhado de seção
VERDE_VIVO_HEX = "27AE60"     # verde de destaque: linha de total / faixa de ênfase
VERDE_CLARO_HEX = "E9F7EE"    # fundo de caixa de título e de callout
CINZA_CLARO_HEX = "F2F2F0"    # fundo de box de destinatário e zebra de tabela
CINZA_HEX = "666666"
CORPO_HEX = "222222"

PRETO = RGBColor(0x00, 0x00, 0x00)
VERDE = RGBColor(0x1F, 0x9D, 0x55)
CINZA = RGBColor(0x66, 0x66, 0x66)
CORPO = RGBColor(0x22, 0x22, 0x22)
BRANCO = RGBColor(0xFF, 0xFF, 0xFF)

# Mantidos por compatibilidade com o restante do módulo
AZUL = PRETO
CINZA_CLARO = CINZA_CLARO_HEX
CABECALHO = PRETO_HEX

MARCA = {
    "nome": "MOVIMENTO.AI",
    "tagline": "Inteligência Artificial Aplicada aos Negócios",
    "byline": "Seu Nome · Cargo, Sua Empresa",
    "rodape_nome": "Seu Nome",
    "rodape_cargo": "Cargo · Sua Empresa",
    "rodape_contato": "contato@suaempresa.com · Cidade, UF",
}

# Ícone da marca: usa o asset da skill de propostas quando disponível.
CAMINHOS_LOGO = [
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "assets", "logo-icon.png"),
    "/sessions/*/mnt/.claude/skills/movimento-ai-proposta/assets/logo-icon.png",
]

# Severidades na paleta da marca (o vermelho/âmbar permanecem por carregarem
# significado; baixa e informativa passam a usar o verde e o cinza da marca).
SEV_COR_MARCA = {
    "critica": "C0392B",
    "alta": "E67E22",
    "media": "B7950B",
    "baixa": VERDE_HEX,
    "info": CINZA_HEX,
}


def logo_path():
    import glob
    for p in CAMINHOS_LOGO:
        if "*" in p:
            achados = glob.glob(p)
            if achados:
                return achados[0]
        elif os.path.isfile(p):
            return os.path.abspath(p)
    return None

ARQUIVOS = {
    "seguranca": ("01_Relatorio_Seguranca.docx", "Relatório de Segurança"),
    "privacidade": ("02_Relatorio_Privacidade.docx",
                    "Relatório de Privacidade e Proteção de Dados"),
    "qualidade": ("03_Relatorio_Qualidade_de_Codigo.docx", "Relatório de Qualidade de Código"),
    "arquitetura": ("04_Relatorio_Arquitetura.docx",
                    "Relatório de Arquitetura e Boas Práticas"),
}

CONFIANCA_LABEL = {
    "confirmado": "Confirmado — evidência direta no artefato",
    "indicio": "Indício — sinal forte, requer confirmação no código-fonte",
    "requer_validacao": "Requer validação — depende de informação do fornecedor ou de teste dinâmico",
}


# --------------------------------------------------------------------------
# Helpers de formatação
# --------------------------------------------------------------------------

def shade(cell, hexcolor):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hexcolor)
    tcPr.append(shd)


def sem_bordas(tabela_obj):
    """Remove as bordas de uma tabela usada como bloco de layout (barra, caixa)."""
    tbl = tabela_obj._tbl
    tblPr = tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    for lado in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{lado}")
        el.set(qn("w:val"), "none")
        el.set(qn("w:sz"), "0")
        borders.append(el)
    tblPr.append(borders)


def margens_celula(cell, cm=0.25):
    tcPr = cell._tc.get_or_add_tcPr()
    mar = OxmlElement("w:tcMar")
    for lado in ("top", "start", "bottom", "end"):
        el = OxmlElement(f"w:{lado}")
        el.set(qn("w:w"), str(int(cm * 567)))
        el.set(qn("w:type"), "dxa")
        mar.append(el)
    tcPr.append(mar)


def borda_inferior(paragraph, cor=VERDE_HEX, sz=8):
    pPr = paragraph._p.get_or_add_pPr()
    pBdr = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), str(sz))
    bottom.set(qn("w:space"), "3")
    bottom.set(qn("w:color"), cor)
    pBdr.append(bottom)
    pPr.append(pBdr)
    return paragraph


def regra(doc, cor=VERDE_HEX, sz=12, space_after=8):
    """Linha horizontal fina — a 'green rule' da identidade."""
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(2)
    p.paragraph_format.space_after = Pt(space_after)
    r = p.add_run()
    r.font.size = Pt(1)
    borda_inferior(p, cor=cor, sz=sz)
    return p


def barra_marca(doc):
    """Barra preta de topo com o ícone da marca, o nome e a tagline."""
    t = doc.add_table(rows=1, cols=2)
    t.autofit = False
    sem_bordas(t)
    larg = [2.2, 13.8]
    for j, w in enumerate(larg):
        t.cell(0, j).width = Cm(w)
    for c in t.row_cells(0):
        shade(c, PRETO_HEX)
        margens_celula(c, 0.30)

    icone = logo_path()
    cimg = t.cell(0, 0)
    cimg.text = ""
    p = cimg.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    if icone:
        try:
            p.add_run().add_picture(icone, width=Cm(1.35))
        except Exception:
            pass

    ctxt = t.cell(0, 1)
    ctxt.text = ""
    p1 = ctxt.paragraphs[0]
    p1.paragraph_format.space_after = Pt(0)
    r = p1.add_run(MARCA["nome"])
    r.bold = True
    r.font.size = Pt(15)
    r.font.color.rgb = BRANCO
    p2 = ctxt.add_paragraph()
    p2.paragraph_format.space_before = Pt(1)
    p2.paragraph_format.space_after = Pt(0)
    r2 = p2.add_run(MARCA["tagline"])
    r2.font.size = Pt(8.5)
    r2.font.color.rgb = RGBColor(0xBB, 0xBB, 0xBB)
    return t


def caixa_titulo(doc, tag, titulo, subtitulo=None, meta_linha=None):
    """Caixa de fundo verde-claro com tag em caixa alta, título e subtítulo."""
    t = doc.add_table(rows=1, cols=1)
    t.autofit = False
    sem_bordas(t)
    c = t.cell(0, 0)
    c.width = Cm(16.0)
    shade(c, VERDE_CLARO_HEX)
    margens_celula(c, 0.38)
    c.text = ""

    p = c.paragraphs[0]
    p.paragraph_format.space_after = Pt(3)
    r = p.add_run(tag.upper())
    r.bold = True
    r.font.size = Pt(8.5)
    r.font.color.rgb = VERDE

    p = c.add_paragraph()
    p.paragraph_format.space_after = Pt(2)
    r = p.add_run(titulo)
    r.bold = True
    r.font.size = Pt(20)
    r.font.color.rgb = PRETO

    if subtitulo:
        p = c.add_paragraph()
        p.paragraph_format.space_after = Pt(2)
        r = p.add_run(subtitulo)
        r.bold = True
        r.font.size = Pt(12)
        r.font.color.rgb = VERDE

    if meta_linha:
        p = c.add_paragraph()
        p.paragraph_format.space_after = Pt(0)
        r = p.add_run(meta_linha)
        r.font.size = Pt(9)
        r.font.color.rgb = CINZA
    return t


def caixa_dupla(doc, esq, dir_):
    """Dois blocos cinza-claro lado a lado (destinatário / data)."""
    t = doc.add_table(rows=1, cols=2)
    t.autofit = False
    sem_bordas(t)
    for j, (rotulo_txt, linhas) in enumerate((esq, dir_)):
        c = t.cell(0, j)
        c.width = Cm(8.0)
        shade(c, CINZA_CLARO_HEX)
        margens_celula(c, 0.30)
        c.text = ""
        p = c.paragraphs[0]
        p.paragraph_format.space_after = Pt(2)
        r = p.add_run(rotulo_txt.upper())
        r.bold = True
        r.font.size = Pt(8)
        r.font.color.rgb = VERDE
        for i, linha in enumerate(linhas):
            p = c.add_paragraph()
            p.paragraph_format.space_after = Pt(1)
            r = p.add_run(str(linha))
            r.font.size = Pt(10 if i == 0 else 9)
            r.bold = (i == 0)
            r.font.color.rgb = CORPO if i == 0 else CINZA
    return t


def callout(doc, rotulo_txt, texto):
    """Caixa verde-clara de destaque, com rótulo em negrito terminado em travessão."""
    t = doc.add_table(rows=1, cols=1)
    t.autofit = False
    sem_bordas(t)
    c = t.cell(0, 0)
    c.width = Cm(16.0)
    shade(c, VERDE_CLARO_HEX)
    margens_celula(c, 0.28)
    c.text = ""
    p = c.paragraphs[0]
    p.paragraph_format.space_after = Pt(0)
    r = p.add_run(f"{rotulo_txt} — ")
    r.bold = True
    r.italic = True
    r.font.size = Pt(9.5)
    r.font.color.rgb = PRETO
    r2 = p.add_run(texto)
    r2.italic = True
    r2.font.size = Pt(9.5)
    r2.font.color.rgb = CORPO
    return t


def faixa_verde(doc, texto, fundo=VERDE_VIVO_HEX):
    """Faixa sólida com texto branco — usada para o veredito do sumário.
    O verde vivo fica reservado para o veredito favorável; um veredito de
    reprovação usa a faixa preta da marca, para não dar sinal visual invertido."""
    t = doc.add_table(rows=1, cols=1)
    t.autofit = False
    sem_bordas(t)
    c = t.cell(0, 0)
    c.width = Cm(16.0)
    shade(c, fundo)
    margens_celula(c, 0.32)
    c.text = ""
    p = c.paragraphs[0]
    p.paragraph_format.space_after = Pt(0)
    r = p.add_run(texto)
    r.bold = True
    r.font.size = Pt(13)
    r.font.color.rgb = BRANCO
    return t


def cell_text(cell, texto, bold=False, size=9.5, color=None, align=None):
    cell.text = ""
    p = cell.paragraphs[0]
    if align:
        p.alignment = align
    r = p.add_run(str(texto))
    r.bold = bold
    r.font.size = Pt(size)
    if color:
        r.font.color.rgb = color
    return p


def tabela(doc, linhas, larguras, cabecalho=True, fonte=9.5, zebra=True):
    """Tabela de dados no padrão da marca: cabeçalho preto com texto branco em
    negrito e zebra cinza-clara nas linhas ímpares."""
    t = doc.add_table(rows=len(linhas), cols=len(larguras))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    for i, linha in enumerate(linhas):
        for j, valor in enumerate(linha):
            c = t.cell(i, j)
            c.width = Cm(larguras[j])
            is_head = cabecalho and i == 0
            cell_text(c, valor, bold=is_head, size=fonte,
                      color=BRANCO if is_head else CORPO)
            margens_celula(c, 0.14)
            if is_head:
                shade(c, PRETO_HEX)
            elif zebra and (i % 2 == 0):
                shade(c, CINZA_CLARO_HEX)
    for row in t.rows:
        for j, c in enumerate(row.cells):
            c.width = Cm(larguras[j])
    return t


def par(doc, texto, size=10.5, bold=False, italic=False, color=None,
        space_after=6, align=None, style=None):
    p = doc.add_paragraph(style=style)
    if align:
        p.alignment = align
    r = p.add_run(texto)
    r.bold = bold
    r.italic = italic
    r.font.size = Pt(size)
    if color:
        r.font.color.rgb = color
    p.paragraph_format.space_after = Pt(space_after)
    return p


def rotulo(doc, titulo, texto=None):
    p = doc.add_paragraph()
    r = p.add_run(titulo)
    r.bold = True
    r.font.size = Pt(10.5)
    r.font.color.rgb = VERDE
    if texto:
        r2 = p.add_run("  " + texto)
        r2.font.size = Pt(10.5)
    p.paragraph_format.space_before = Pt(8)
    p.paragraph_format.space_after = Pt(2)
    return p


def bullets(doc, itens, style="List Bullet", size=10):
    for it in itens:
        p = doc.add_paragraph(style=style)
        r = p.add_run(str(it))
        r.font.size = Pt(size)
        p.paragraph_format.space_after = Pt(2)


def numerados(doc, texto_passos, size=10):
    """Recomendações vêm como '1) ... 2) ...' — converte em lista numerada."""
    partes = []
    atual = ""
    for token in texto_passos.replace("\n", " ").split():
        if len(token) <= 3 and token.rstrip(")").isdigit() and token.endswith(")"):
            if atual.strip():
                partes.append(atual.strip())
            atual = ""
        else:
            atual += " " + token
    if atual.strip():
        partes.append(atual.strip())
    if not partes:
        partes = [texto_passos]
    # Numeração escrita à mão: o estilo "List Number" do Word continua a contagem entre
    # blocos, o que faria o passo 1 do segundo achado aparecer como 6.
    for n, p_txt in enumerate(partes, start=1):
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Cm(0.9)
        p.paragraph_format.first_line_indent = Cm(-0.6)
        p.paragraph_format.space_after = Pt(2)
        r = p.add_run(f"{n}. ")
        r.bold = True
        r.font.size = Pt(size)
        r2 = p.add_run(p_txt)
        r2.font.size = Pt(size)


def campo(paragraph, instrucao):
    r = paragraph.add_run()
    fc = OxmlElement("w:fldChar")
    fc.set(qn("w:fldCharType"), "begin")
    it = OxmlElement("w:instrText")
    it.set(qn("xml:space"), "preserve")
    it.text = instrucao
    sep = OxmlElement("w:fldChar")
    sep.set(qn("w:fldCharType"), "separate")
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    r._r.append(fc)
    r._r.append(it)
    r._r.append(sep)
    r._r.append(end)


def rodape(doc, texto):
    """Rodapé da marca: regra verde, identificação do documento à esquerda e
    assinatura movimento.ai à direita."""
    for section in doc.sections:
        p = section.footer.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p.paragraph_format.space_after = Pt(0)
        borda_superior = OxmlElement("w:pBdr")
        top = OxmlElement("w:top")
        top.set(qn("w:val"), "single")
        top.set(qn("w:sz"), "10")
        top.set(qn("w:space"), "4")
        top.set(qn("w:color"), VERDE_HEX)
        borda_superior.append(top)
        p._p.get_or_add_pPr().append(borda_superior)

        r = p.add_run(MARCA["nome"] + "  ·  ")
        r.bold = True
        r.font.size = Pt(8)
        r.font.color.rgb = VERDE
        r2 = p.add_run(texto + "   |   Página ")
        r2.font.size = Pt(8)
        r2.font.color.rgb = CINZA
        campo(p, "PAGE")
        r3 = p.add_run(" de ")
        r3.font.size = Pt(8)
        r3.font.color.rgb = CINZA
        campo(p, "NUMPAGES")
        for run in p.runs[2:]:
            run.font.size = Pt(8)
            run.font.color.rgb = CINZA

        p2 = section.footer.add_paragraph()
        p2.paragraph_format.space_before = Pt(1)
        r4 = p2.add_run(MARCA["rodape_contato"])
        r4.font.size = Pt(7.5)
        r4.font.color.rgb = CINZA


def novo_doc():
    doc = Document()
    st = doc.styles["Normal"]
    st.font.name = "Calibri"
    st.font.size = Pt(10)
    st.font.color.rgb = CORPO
    st.paragraph_format.space_after = Pt(6)

    # Seções (Heading 1): preto em negrito com sublinhado verde, como nas propostas.
    for lvl, tam, cor in ((1, 12.5, PRETO), (2, 11.5, PRETO), (3, 10.5, VERDE)):
        try:
            h = doc.styles[f"Heading {lvl}"]
            h.font.name = "Calibri"
            h.font.size = Pt(tam)
            h.font.color.rgb = cor
            h.font.bold = True
            h.paragraph_format.space_before = Pt(14 if lvl == 1 else 10)
            h.paragraph_format.space_after = Pt(6)
            if lvl == 1:
                pPr = h.element.get_or_add_pPr()
                pBdr = OxmlElement("w:pBdr")
                bottom = OxmlElement("w:bottom")
                bottom.set(qn("w:val"), "single")
                bottom.set(qn("w:sz"), "10")
                bottom.set(qn("w:space"), "3")
                bottom.set(qn("w:color"), VERDE_HEX)
                pBdr.append(bottom)
                pPr.append(pBdr)
        except KeyError:
            pass

    for s in doc.sections:
        s.top_margin = Cm(1.8)
        s.bottom_margin = Cm(2.0)
        s.left_margin = Cm(2.2)
        s.right_margin = Cm(2.2)
    return doc


def capa(doc, titulo, subtitulo, meta, artefato, ident, classificacao="CONFIDENCIAL"):
    """Capa no padrão movimento.ai: barra preta da marca, regra verde, caixa de
    título verde-clara, box duplo destinatário/data, byline e ficha do artefato."""
    barra_marca(doc)
    regra(doc, VERDE_HEX, sz=14, space_after=10)

    app_nome = meta.get("app") or ident.get("nome_app") or "Aplicativo Android"
    versao = f"{ident.get('versao_nome') or '—'} (versionCode {ident.get('versao_codigo') or '—'})"
    caixa_titulo(
        doc,
        "AUDITORIA TÉCNICA DE APLICATIVO",
        titulo,
        subtitulo,
        f"{app_nome}  ·  {ident.get('pacote') or '—'}  ·  versão {versao}",
    )
    doc.add_paragraph().paragraph_format.space_after = Pt(4)

    caixa_dupla(
        doc,
        ("Fornecedor auditado", [meta.get("fornecedor") or "—",
                                 "Responsável pelo desenvolvimento e pelas correções"]),
        ("Contratante", [meta.get("cliente") or "—",
                         (f"Contrato {meta['contrato']}" if meta.get("contrato")
                          else artefato.get("data_analise", "—"))]),
    )
    doc.add_paragraph().paragraph_format.space_after = Pt(2)

    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(6)
    r = p.add_run(MARCA["byline"])
    r.italic = True
    r.font.size = Pt(9)
    r.font.color.rgb = CINZA

    regra(doc, VERDE_HEX, sz=8, space_after=10)

    doc.add_heading("Identificação do artefato analisado", level=1)
    linhas = [["Item", "Informação"]]
    campos = [
        ("Aplicativo", app_nome),
        ("Pacote (applicationId)", ident.get("pacote") or "—"),
        ("Versão", versao),
        ("Arquivo analisado", artefato.get("arquivo") or "—"),
        ("SHA-256 do artefato", artefato.get("sha256") or "—"),
        ("Tamanho", f"{artefato.get('tamanho_mb', '—')} MB"),
        ("Data da análise", artefato.get("data_analise") or "—"),
    ]
    linhas += [[k, str(v)] for k, v in campos]
    tabela(doc, linhas, [5.0, 11.0])

    callout(doc, f"{classificacao} — uso restrito",
            "este documento contém informações sobre vulnerabilidades ainda não corrigidas. "
            "Sua circulação deve ser limitada às pessoas envolvidas na correção e no aceite "
            "do artefato.")
    doc.add_page_break()


def sumario(doc):
    doc.add_heading("Sumário", level=1)
    p = doc.add_paragraph()
    campo(p, r'TOC \o "1-3" \h \z \u')
    par(doc, "(Abra este documento no Word e pressione F9 para atualizar o sumário.)",
        size=9, italic=True, color=CINZA)
    doc.add_page_break()


def escopo_metodologia(doc, limitacoes, area=None):
    doc.add_heading("Objetivo e escopo", level=1)
    escopo = ("Este relatório documenta o resultado da inspeção técnica do arquivo .apk entregue "
              "pelo fornecedor. A análise é estática: o artefato foi descompactado e inspecionado "
              "sem execução do aplicativo. O objetivo é apontar, com evidência, os pontos que "
              "precisam ser corrigidos antes do aceite, e oferecer para cada um deles uma "
              "recomendação executável.")
    if area:
        escopo += (" O escopo deste documento é a área de " + catalogo.AREAS[area] +
                   "; as demais áreas são tratadas em relatórios próprios do mesmo pacote.")
    par(doc, escopo)

    doc.add_heading("Metodologia", level=1)
    par(doc, "A inspeção seguiu as seguintes etapas:")
    bullets(doc, [
        "Verificação de integridade e identificação do artefato (hashes, assinatura, certificado).",
        "Análise do AndroidManifest.xml: permissões, componentes exportados, flags de segurança "
        "e configuração de rede.",
        "Inventário do conteúdo do pacote: recursos, assets, bibliotecas nativas e arquivos indevidos.",
        "Extração do pool de strings dos arquivos DEX para identificar uso de API, endpoints, "
        "segredos embutidos, bibliotecas de terceiros e indícios de tratamento de dados pessoais.",
        "Aplicação de um catálogo de verificações derivado do OWASP MASVS/MASTG, da LGPD "
        "(Lei nº 13.709/2018) e das normas ISO/IEC 27001 e ISO/IEC 27701.",
        "Classificação de cada achado por severidade e por grau de confiança da evidência.",
    ])

    doc.add_heading("Como ler os achados", level=1)
    par(doc, "Cada achado indica o grau de confiança da evidência, para que o fornecedor saiba "
             "o que já está comprovado e o que precisa ser confirmado em conjunto:")
    linhas = [["Confiança", "Significado", "O que se espera do fornecedor"]]
    linhas += [
        ["Confirmado", "Evidência direta no artefato entregue.",
         "Corrigir e apresentar evidência da correção."],
        ["Indício", "Sinal forte identificado na análise estática, sem acesso ao código-fonte.",
         "Confirmar no código-fonte e corrigir, ou demonstrar por que não se aplica."],
        ["Requer validação", "Depende de informação, documento ou teste que só o fornecedor pode fornecer.",
         "Fornecer a evidência ou documentação solicitada no prazo acordado."],
    ]
    tabela(doc, linhas, [3.0, 6.5, 6.5])

    doc.add_paragraph()
    par(doc, "Prazos sugeridos por severidade, contados a partir do aceite deste relatório:")
    linhas = [["Severidade", "Prazo sugerido", "Critério"]]
    linhas += [
        ["Crítica", "7 dias corridos", "Risco de comprometimento imediato ou vazamento de dados pessoais."],
        ["Alta", "15 dias corridos", "Falha explorável ou não conformidade legal relevante."],
        ["Média", "30 dias corridos", "Fragilidade que amplia risco ou dificulta a manutenção."],
        ["Baixa", "60 dias corridos", "Melhoria de robustez, higiene de código ou eficiência."],
        ["Informativa", "Próximo ciclo", "Item de processo ou de documentação a evidenciar."],
    ]
    tabela(doc, linhas, [3.0, 4.0, 9.0])

    if limitacoes:
        doc.add_heading("Limitações da análise", level=1)
        par(doc, "Os pontos abaixo não puderam ser verificados e devem ser cobertos por "
                 "informação do fornecedor ou por teste dinâmico complementar:")
        bullets(doc, limitacoes)
    doc.add_page_break()


def identificacao_tecnica(doc, inv):
    if not inv:
        return
    doc.add_heading("Identificação técnica do artefato", level=1)
    ident = inv.get("identificacao", {}) or {}
    dexinfo = inv.get("dex", {}) or {}
    asg = inv.get("assinatura", {}) or {}
    linhas = [["Atributo", "Valor"]]
    linhas += [
        ["Pacote", ident.get("pacote") or "—"],
        ["minSdkVersion", str(ident.get("min_sdk") or "—")],
        ["targetSdkVersion", str(ident.get("target_sdk") or "—")],
        ["Arquivos DEX", str(dexinfo.get("arquivos", "—"))],
        ["Referências de método", f"{dexinfo.get('metodos', 0):,}".replace(",", ".")],
        ["Classes", f"{dexinfo.get('classes', 0):,}".replace(",", ".")],
        ["Assinatura v1 / v2 / v3", f"{asg.get('v1')} / {asg.get('v2')} / {asg.get('v3')}"],
        ["Permissões declaradas", str(len((inv.get("permissoes", {}) or {}).get("todas", [])))],
        ["Permissões perigosas", str(len((inv.get("permissoes", {}) or {}).get("perigosas", [])))],
        ["SDKs de terceiros identificados", str(len(inv.get("sdks_terceiros", {}) or {}))],
        ["Hosts referenciados", str(len((inv.get("rede", {}) or {}).get("hosts", [])))],
        ["Bibliotecas nativas (ABIs)",
         ", ".join((inv.get("conteudo", {}) or {}).get("bibliotecas_nativas", {}).keys()) or "nenhuma"],
    ]
    tabela(doc, linhas, [6.0, 10.0])
    doc.add_paragraph()


def resumo_achados(doc, achados, titulo="Resumo dos achados"):
    doc.add_heading(titulo, level=1)
    sev = Counter(a["severidade"] for a in achados)
    linhas = [["Severidade", "Quantidade", "Prazo sugerido"]]
    for s in catalogo.SEVERIDADES:
        sla = catalogo.SEV_SLA_DIAS[s]
        linhas.append([catalogo.SEV_LABEL[s], str(sev.get(s, 0)),
                       f"{sla} dias" if sla else "Próximo ciclo"])
    linhas.append(["Total", str(len(achados)), ""])
    t = tabela(doc, linhas, [5.0, 4.0, 7.0], zebra=False)
    for i, s in enumerate(catalogo.SEVERIDADES, start=1):
        if sev.get(s, 0):
            shade(t.cell(i, 0), SEV_COR_MARCA[s])
            for p in t.cell(i, 0).paragraphs:
                for r in p.runs:
                    r.font.color.rgb = BRANCO
                    r.bold = True
    doc.add_paragraph()

    linhas = [["ID", "Achado", "Severidade", "Confiança"]]
    for a in ordenar(achados):
        linhas.append([a["id"], a["titulo"], catalogo.SEV_LABEL[a["severidade"]],
                       CONFIANCA_LABEL.get(a["confianca"], a["confianca"]).split(" —")[0]])
    tabela(doc, linhas, [2.0, 8.5, 2.7, 2.8], fonte=9)
    doc.add_page_break()


def ordenar(achados):
    ordem = {s: i for i, s in enumerate(catalogo.SEVERIDADES)}
    return sorted(achados, key=lambda a: (ordem.get(a["severidade"], 9), a["id"]))


def refs_texto(refs):
    partes = []
    if refs.get("masvs"):
        partes.append("OWASP MASVS: " + ", ".join(refs["masvs"]))
    if refs.get("mastg"):
        partes.append("OWASP MASTG: " + ", ".join(refs["mastg"]))
    if refs.get("lgpd"):
        partes.append("LGPD (Lei nº 13.709/2018): " + "; ".join(refs["lgpd"]))
    if refs.get("iso"):
        partes.append("ISO/IEC: " + "; ".join(refs["iso"]))
    return " | ".join(partes) or "—"


def bloco_achado(doc, a, n):
    regra = catalogo.get(a["id"]) or {}
    doc.add_heading(f"{a['id']} — {a['titulo']}", level=2)

    sev = a["severidade"]
    sla = catalogo.SEV_SLA_DIAS.get(sev)
    linhas = [
        ["Severidade", catalogo.SEV_LABEL[sev]],
        ["Área", catalogo.AREAS.get(a["area"], a["area"])],
        ["Confiança da evidência", CONFIANCA_LABEL.get(a["confianca"], a["confianca"])],
        ["Prazo sugerido", f"{sla} dias corridos" if sla else "Próximo ciclo de manutenção"],
        ["Referências normativas", refs_texto(regra.get("refs", {}))],
    ]
    t = tabela(doc, linhas, [4.5, 11.5], cabecalho=False, fonte=9.5, zebra=False)
    for r in t.rows:
        shade(r.cells[0], CINZA_CLARO_HEX)
        for p in r.cells[0].paragraphs:
            for run in p.runs:
                run.bold = True
    shade(t.cell(0, 1), SEV_COR_MARCA[sev])
    for p in t.cell(0, 1).paragraphs:
        for run in p.runs:
            run.font.color.rgb = BRANCO
            run.bold = True

    rotulo(doc, "O que foi observado")
    par(doc, regra.get("descricao", ""), size=10)

    rotulo(doc, "Evidências")
    if a.get("evidencias"):
        bullets(doc, a["evidencias"])
        if a.get("total_evidencias", 0) > len(a["evidencias"]):
            par(doc, f"(+{a['total_evidencias'] - len(a['evidencias'])} ocorrência(s) adicionais "
                     "registradas nos arquivos de evidência que acompanham este relatório.)",
                size=9, italic=True, color=CINZA)
    else:
        par(doc, "Ausência de controle — ver descrição acima.", size=10)

    rotulo(doc, "Por que isso importa")
    par(doc, regra.get("impacto", ""), size=10)

    rotulo(doc, "Como corrigir")
    numerados(doc, regra.get("recomendacao", ""))

    if a.get("nota"):
        doc.add_paragraph().paragraph_format.space_after = Pt(0)
        callout(doc, "Observação da auditoria", a["nota"])
        doc.add_paragraph().paragraph_format.space_after = Pt(0)

    linhas = [["Resposta do fornecedor", "Prazo assumido", "Evidência da correção", "Status"],
              ["", "", "", ""]]
    t = tabela(doc, linhas, [6.0, 3.0, 4.0, 3.0], fonte=9, zebra=False)
    t.rows[1].height = Cm(1.4)
    doc.add_paragraph()


# --------------------------------------------------------------------------
# Documentos
# --------------------------------------------------------------------------

def relatorio_area(area, achados, dados, inv, out_dir):
    arquivo, titulo = ARQUIVOS[area]
    meta = dados.get("meta", {})
    doc = novo_doc()
    capa(doc, titulo, "Inspeção estática de aplicativo Android (.apk)",
         meta, dados.get("artefato", {}), dados.get("identificacao", {}))
    rodape(doc, f"{titulo} — {meta.get('app') or dados.get('identificacao', {}).get('pacote') or 'APK'}")
    sumario(doc)
    escopo_metodologia(doc, dados.get("limitacoes", []), area=area)
    identificacao_tecnica(doc, inv)
    resumo_achados(doc, achados)

    doc.add_heading("Achados detalhados", level=1)
    if not achados:
        par(doc, "Nenhum achado registrado nesta área com base nas verificações automatizadas "
                 "aplicadas. Isso não equivale a ausência de risco: consulte a seção de "
                 "limitações e complemente com análise dinâmica.")
    for n, a in enumerate(ordenar(achados), start=1):
        bloco_achado(doc, a, n)

    plano_correcao(doc, achados, titulo_secao="Plano de correção desta área")
    referencias(doc)
    caminho = os.path.join(out_dir, arquivo)
    doc.save(caminho)
    return caminho


def plano_correcao(doc, achados, titulo_secao="Plano de correção"):
    doc.add_page_break()
    doc.add_heading(titulo_secao, level=1)
    par(doc, "A tabela abaixo consolida os itens a corrigir. As colunas de responsável, data e "
             "status devem ser preenchidas pelo fornecedor e acompanhadas em reunião de status.")
    linhas = [["ID", "Achado", "Sev.", "Prazo", "Responsável", "Data prevista", "Status"]]
    for a in ordenar(achados):
        sla = catalogo.SEV_SLA_DIAS.get(a["severidade"])
        linhas.append([a["id"], a["titulo"], catalogo.SEV_LABEL[a["severidade"]][:4],
                       f"{sla}d" if sla else "—", "", "", ""])
    tabela(doc, linhas, [1.8, 6.2, 1.4, 1.4, 2.2, 1.9, 1.6], fonte=8.5)


def referencias(doc):
    doc.add_page_break()
    doc.add_heading("Referências normativas utilizadas", level=1)
    bullets(doc, [
        "OWASP Mobile Application Security Verification Standard (MASVS) — requisitos de "
        "segurança para aplicações móveis.",
        "OWASP Mobile Application Security Testing Guide (MASTG) — procedimentos de teste "
        "correspondentes aos requisitos do MASVS.",
        "Lei nº 13.709/2018 (Lei Geral de Proteção de Dados Pessoais — LGPD).",
        "ISO/IEC 27001:2022 — Sistema de gestão de segurança da informação (controles do Anexo A).",
        "ISO/IEC 27701:2019 — Extensão de gestão de privacidade da informação (PIMS).",
        "Diretrizes de segurança e privacidade da plataforma Android e políticas de publicação "
        "da Google Play.",
    ])
    doc.add_paragraph()
    par(doc, "As referências indicadas em cada achado servem para rastrear a exigência até a norma "
             "de origem. Elas não substituem a avaliação jurídica: a caracterização de conformidade "
             "com a LGPD depende do contexto de tratamento, que deve ser confirmado com o "
             "Encarregado (DPO) da organização.", size=9.5, italic=True, color=CINZA)


def sumario_executivo(dados, achados, inv, out_dir):
    meta = dados.get("meta", {})
    ident = dados.get("identificacao", {})
    resumo = dados.get("resumo", {})
    sev = Counter(a["severidade"] for a in achados)
    area_sev = defaultdict(Counter)
    for a in achados:
        area_sev[a["area"]][a["severidade"]] += 1

    doc = novo_doc()
    capa(doc, "Sumário Executivo", "Auditoria técnica de aplicativo Android (.apk)",
         meta, dados.get("artefato", {}), ident)
    rodape(doc, "Sumário Executivo — Auditoria de APK")

    doc.add_heading("Panorama", level=1)
    criticas, altas = sev.get("critica", 0), sev.get("alta", 0)
    medias, baixas = sev.get("media", 0), sev.get("baixa", 0)
    risco = resumo.get("indice_risco", 0)

    if criticas:
        veredito = ("Não recomendado para aceite no estado atual.")
        justificativa = (f"Foram identificados {criticas} achado(s) de severidade crítica, que "
                         "representam risco de comprometimento do aplicativo ou de dados pessoais "
                         "e devem ser corrigidos antes de qualquer publicação ou homologação.")
    elif altas >= 5:
        veredito = "Aceite condicionado à correção dos itens de severidade alta."
        justificativa = (f"Não há achados críticos, mas {altas} achados de severidade alta "
                         "concentram risco relevante de segurança e de conformidade. Recomenda-se "
                         "aceite condicional, com plano de correção formalizado e nova verificação.")
    elif altas:
        veredito = "Aceite condicional, com correções acordadas em cronograma."
        justificativa = (f"{altas} achado(s) de severidade alta precisam de correção, mas o "
                         "conjunto não impede a continuidade mediante plano formal e reverificação.")
    else:
        veredito = "Aceite recomendado, com melhorias de manutenção."
        justificativa = ("Não foram identificados achados críticos ou altos nas verificações "
                         "aplicadas. Os pontos abertos são de melhoria e podem ser tratados no "
                         "ciclo normal de manutenção.")

    favoravel = not criticas and not altas
    faixa_verde(doc, veredito, fundo=VERDE_VIVO_HEX if favoravel else PRETO_HEX)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)
    par(doc, justificativa)
    par(doc, "Esta conclusão vale para a análise estática do artefato indicado. Ela não substitui "
             "teste dinâmico, teste de intrusão da API de backend nem avaliação jurídica de "
             "conformidade.", size=9.5, italic=True, color=CINZA)

    doc.add_paragraph()
    linhas = [["Indicador", "Valor"]]
    linhas += [
        ["Total de achados", str(len(achados))],
        ["Críticos", str(criticas)],
        ["Altos", str(altas)],
        ["Médios", str(medias)],
        ["Baixos", str(baixas)],
        ["Informativos", str(sev.get("info", 0))],
        ["Índice de risco (soma ponderada: crítica×10, alta×6, média×3, baixa×1)", str(risco)],
    ]
    t = tabela(doc, linhas, [10.0, 6.0])
    doc.add_paragraph()

    doc.add_heading("Distribuição por área", level=1)
    linhas = [["Área", "Crítica", "Alta", "Média", "Baixa", "Info", "Total"]]
    for area, nome in catalogo.AREAS.items():
        c = area_sev[area]
        total = sum(c.values())
        linhas.append([nome, str(c["critica"]), str(c["alta"]), str(c["media"]),
                       str(c["baixa"]), str(c["info"]), str(total)])
    tabela(doc, linhas, [6.0, 1.8, 1.6, 1.6, 1.6, 1.6, 1.8])
    doc.add_paragraph()

    doc.add_heading("Principais riscos", level=1)
    par(doc, "Os itens abaixo concentram o maior risco e devem ser priorizados na conversa com o "
             "fornecedor. O detalhamento técnico e as recomendações estão nos relatórios por área.")
    prioritarios = [a for a in ordenar(achados)
                    if a["severidade"] in ("critica", "alta")][:10]
    if prioritarios:
        linhas = [["ID", "Risco", "Área", "Sev.", "Prazo"]]
        for a in prioritarios:
            sla = catalogo.SEV_SLA_DIAS.get(a["severidade"])
            linhas.append([a["id"], a["titulo"], catalogo.AREAS[a["area"]].split()[0],
                           catalogo.SEV_LABEL[a["severidade"]], f"{sla} dias" if sla else "—"])
        tabela(doc, linhas, [1.8, 7.6, 2.6, 2.0, 2.0], fonte=9)
    else:
        par(doc, "Nenhum achado crítico ou alto identificado.")

    doc.add_paragraph()
    doc.add_heading("Exposição regulatória (LGPD)", level=1)
    priv = [a for a in achados if a["area"] == "privacidade"]
    artigos = []
    for a in priv:
        regra = catalogo.get(a["id"]) or {}
        artigos.extend(regra.get("refs", {}).get("lgpd", []))
    top_art = Counter(artigos).most_common(8)
    if top_art:
        par(doc, f"Foram registrados {len(priv)} achados na área de privacidade. Os dispositivos "
                 "da LGPD mais recorrentes entre eles são:")
        bullets(doc, [f"{art} — referenciado em {n} achado(s)" for art, n in top_art])
        par(doc, "A caracterização definitiva de conformidade depende do contexto de tratamento e "
                 "deve ser validada pelo Encarregado (DPO) da organização.",
            size=9.5, italic=True, color=CINZA)
    else:
        par(doc, "Nenhum achado de privacidade registrado nas verificações aplicadas.")

    doc.add_page_break()
    doc.add_heading("Próximos passos recomendados", level=1)
    passos = [
        "Enviar ao fornecedor os relatórios técnicos por área, com prazo formal de resposta.",
        "Realizar reunião de alinhamento para validar os achados marcados como 'indício' e "
        "'requer validação', que dependem de acesso ao código-fonte ou a documentos.",
        "Obter do fornecedor o plano de correção preenchido, com responsável e data por item.",
        "Exigir, junto com a nova versão, as evidências de correção listadas em cada achado.",
        "Reexecutar esta auditoria sobre o artefato corrigido e emitir relatório de reverificação.",
        "Incluir no contrato de manutenção: atualização anual de targetSdk, análise de composição "
        "de dependências no pipeline e varredura de segredos como gate de publicação.",
    ]
    for i, p in enumerate(passos, 1):
        pr = doc.add_paragraph()
        pr.paragraph_format.left_indent = Cm(0.9)
        pr.paragraph_format.first_line_indent = Cm(-0.6)
        pr.paragraph_format.space_after = Pt(3)
        r = pr.add_run(f"{i}. ")
        r.bold = True
        r.font.size = Pt(10.5)
        r2 = pr.add_run(p)
        r2.font.size = Pt(10.5)

    if dados.get("limitacoes"):
        doc.add_heading("O que não foi coberto", level=1)
        bullets(doc, dados["limitacoes"])
        par(doc, "Recomenda-se complementar com análise dinâmica (execução instrumentada, "
                 "interceptação de tráfego) e teste de intrusão da API de backend.",
            size=10, italic=True)

    caminho = os.path.join(out_dir, "00_Sumario_Executivo.docx")
    doc.save(caminho)
    return caminho


def plano_consolidado(dados, achados, out_dir):
    meta = dados.get("meta", {})
    doc = novo_doc()
    capa(doc, "Plano de Correção", "Consolidado de todas as áreas — documento de trabalho",
         meta, dados.get("artefato", {}), dados.get("identificacao", {}))
    rodape(doc, "Plano de Correção — Auditoria de APK")
    par(doc, "Este documento é o instrumento de acompanhamento da correção. O fornecedor deve "
             "preencher responsável, data prevista, status e evidência de cada item, e devolvê-lo "
             "atualizado a cada ciclo de status.")
    doc.add_paragraph()
    for area, nome in catalogo.AREAS.items():
        da_area = [a for a in achados if a["area"] == area]
        if not da_area:
            continue
        doc.add_heading(nome, level=1)
        linhas = [["ID", "Achado", "Sev.", "Prazo", "Responsável", "Data prevista",
                   "Evidência", "Status"]]
        for a in ordenar(da_area):
            sla = catalogo.SEV_SLA_DIAS.get(a["severidade"])
            linhas.append([a["id"], a["titulo"], catalogo.SEV_LABEL[a["severidade"]][:4],
                           f"{sla}d" if sla else "—", "", "", "", ""])
        tabela(doc, linhas, [1.6, 5.0, 1.2, 1.2, 2.0, 1.8, 1.8, 1.4], fonte=8)
        doc.add_paragraph()
    caminho = os.path.join(out_dir, "05_Plano_de_Correcao.docx")
    doc.save(caminho)
    return caminho


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--findings", required=True)
    p.add_argument("--inventario", default=None)
    p.add_argument("--out", required=True)
    p.add_argument("--cliente", default=None)
    p.add_argument("--fornecedor", default=None)
    p.add_argument("--app", default=None)
    p.add_argument("--contrato", default=None)
    args = p.parse_args()

    with open(args.findings) as f:
        dados = json.load(f)
    inv = None
    if args.inventario and os.path.isfile(args.inventario):
        with open(args.inventario) as f:
            inv = json.load(f)

    meta = dados.setdefault("meta", {})
    for k, v in (("cliente", args.cliente), ("fornecedor", args.fornecedor),
                 ("app", args.app), ("contrato", args.contrato)):
        if v:
            meta[k] = v

    os.makedirs(args.out, exist_ok=True)
    achados = dados.get("achados", [])

    gerados = [sumario_executivo(dados, achados, inv, args.out)]
    for area in ARQUIVOS:
        da_area = [a for a in achados if a["area"] == area]
        gerados.append(relatorio_area(area, da_area, dados, inv, args.out))
    gerados.append(plano_consolidado(dados, achados, args.out))

    for g in gerados:
        print(g)


if __name__ == "__main__":
    main()
