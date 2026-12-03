// r12_gen.js — Rapor 12 DOCX üretici (R1 kapak + DM-1, 3 bölüm: kapak/TOC/gövde)
const {
  Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell,
  PageBreak, Header, Footer, PageNumber, NumberFormat, SectionType,
  AlignmentType, HeadingLevel, WidthType, BorderStyle, ShadingType,
  LevelFormat, TableOfContents, TableLayoutType,
} = require("docx");
const fs = require("fs");
const C = require("./r12_content.js");

// ── DM-1 Deep Cyan paleti (tech rapor) ──
const PAL = {
  bg: "162235", titleColor: "FFFFFF", subtitleColor: "B0B8C0",
  metaColor: "90989F", footerColor: "687078", accent: "37DCF2",
  hColor: "1B6B7A", // gövde başlıkları: koyulaştırılmış accent (beyaz sayfa için)
  tbl: { headerBg: "1B6B7A", headerText: "FFFFFF", innerLine: "C8DDE2", surface: "EDF3F5" },
};
const NB = { style: BorderStyle.NONE, size: 0, color: "FFFFFF" };
const noBorders = { top: NB, bottom: NB, left: NB, right: NB };
const allNoBorders = { top: NB, bottom: NB, left: NB, right: NB, insideHorizontal: NB, insideVertical: NB };
const FONT = { ascii: "Times New Roman", eastAsia: "SimHei" };
const FONTB = { ascii: "Times New Roman", eastAsia: "SimSun" };

// ── Latin genişlik tahmini (CJK değil: ~pt*11 twip/karakter) ──
function textWidthTw(text, pt) {
  let w = 0;
  for (const ch of text) w += /[A-ZMWO]/.test(ch) ? pt * 13 : pt * 11;
  return w;
}
function splitTitleLatin(title, maxW, pt) {
  const words = title.split(" ");
  const lines = []; let cur = "";
  for (const w of words) {
    const cand = cur ? cur + " " + w : w;
    if (textWidthTw(cand, pt) <= maxW || !cur) cur = cand;
    else { lines.push(cur); cur = w; }
  }
  if (cur) lines.push(cur);
  if (lines.length > 1 && lines[lines.length - 1].length <= 4) {
    const last = lines.pop();
    lines[lines.length - 1] += " " + last;
  }
  return lines;
}
function calcTitleLayoutLatin(title, maxW, preferredPt = 40, minPt = 24) {
  let pt = preferredPt, lines;
  while (pt >= minPt) {
    lines = splitTitleLatin(title, maxW, pt);
    if (lines.length <= 3) break;
    pt -= 2;
  }
  return { titlePt: pt, titleLines: lines };
}
function calcCoverSpacing(prm) {
  const { titleLineCount = 1, titlePt = 36, hasSubtitle = false, hasEnglishLabel = false,
    metaLineCount = 0, fixedHeight = 800, pageHeight = 16838 } = prm;
  const SAFETY = 1200;
  const usable = pageHeight - SAFETY;
  const titleH = titleLineCount * (titlePt * 23 + 200);
  const subH = hasSubtitle ? (12 * 23 + 600) : 0;
  const engH = hasEnglishLabel ? (9 * 23 + 600) : 0;
  const metaH = metaLineCount * (10 * 23 + 100);
  const implicit = 3 * 300;
  const content = titleH + subH + engH + metaH + fixedHeight + implicit;
  const remaining = Math.max(usable - content, 400);
  const FOOTER_MIN = 800;
  const rawTop = Math.floor(remaining * 0.45), rawBottom = Math.floor(remaining * 0.45);
  const bottomSpacing = Math.max(rawBottom, FOOTER_MIN);
  const topSpacing = Math.max(rawTop - Math.max(0, FOOTER_MIN - rawBottom), 400);
  return { topSpacing, bottomSpacing };
}

// ── R1 kapak (tek 16838 sarmalayıcı, yuvalanmış tablo yok) ──
function buildCoverR1(cfg) {
  const padL = 1200, padR = 800;
  const availableWidth = 11906 - padL - padR - 300;
  const { titlePt, titleLines } = calcTitleLayoutLatin(cfg.title, availableWidth, 40, 24);
  const titleSize = titlePt * 2;
  const spacing = calcCoverSpacing({
    titleLineCount: titleLines.length, titlePt,
    hasSubtitle: !!cfg.subtitle, hasEnglishLabel: !!cfg.englishLabel,
    metaLineCount: (cfg.metaLines || []).length, fixedHeight: 400,
  });
  const accentLeft = { style: BorderStyle.SINGLE, size: 8, color: PAL.accent, space: 12 };
  const ch = [];
  ch.push(new Paragraph({ spacing: { before: spacing.topSpacing } }));
  if (cfg.englishLabel) {
    ch.push(new Paragraph({
      indent: { left: padL, right: padR }, spacing: { after: 500 },
      border: { bottom: { style: BorderStyle.SINGLE, size: 6, color: PAL.accent, space: 8 } },
      children: [new TextRun({ text: cfg.englishLabel.split("").join("  "), size: 18, color: PAL.accent, font: { ascii: "Calibri", eastAsia: "SimHei" }, characterSpacing: 40 })],
    }));
  }
  for (let i = 0; i < titleLines.length; i++) {
    ch.push(new Paragraph({
      indent: { left: padL },
      spacing: { after: i < titleLines.length - 1 ? 100 : 300, line: Math.ceil(titlePt * 23), lineRule: "atLeast" },
      children: [new TextRun({ text: titleLines[i], size: titleSize, bold: true, color: PAL.titleColor, font: { eastAsia: "SimHei", ascii: "Arial" } })],
    }));
  }
  if (cfg.subtitle) {
    ch.push(new Paragraph({
      indent: { left: padL, right: padR }, spacing: { after: 800 },
      children: [new TextRun({ text: cfg.subtitle, size: 24, color: PAL.subtitleColor, font: { eastAsia: "Microsoft YaHei", ascii: "Arial" } })],
    }));
  }
  for (const line of (cfg.metaLines || [])) {
    ch.push(new Paragraph({
      indent: { left: padL + 200, right: padR }, spacing: { after: 80 },
      border: { left: accentLeft },
      children: [new TextRun({ text: line, size: 24, color: PAL.metaColor, font: { eastAsia: "Microsoft YaHei", ascii: "Arial" } })],
    }));
  }
  ch.push(new Paragraph({ spacing: { before: spacing.bottomSpacing } }));
  ch.push(new Paragraph({
    indent: { left: padL, right: padR },
    border: { top: { style: BorderStyle.SINGLE, size: 2, color: PAL.accent, space: 8 } },
    spacing: { before: 200 },
    children: [
      new TextRun({ text: cfg.footerLeft || "", size: 16, color: PAL.footerColor, font: { ascii: "Arial" } }),
      new TextRun({ text: "                                        " }),
      new TextRun({ text: cfg.footerRight || "", size: 16, color: PAL.footerColor, font: { ascii: "Arial" } }),
    ],
  }));
  return [new Table({
    width: { size: 100, type: WidthType.PERCENTAGE },
    layout: TableLayoutType.FIXED,
    borders: allNoBorders,
    rows: [new TableRow({
      height: { value: 16838, rule: "exact" },
      children: [new TableCell({
        shading: { type: ShadingType.CLEAR, fill: PAL.bg }, borders: noBorders,
        verticalAlign: "top",
        children: ch,
      })],
    })],
  })];
}

// ── Gövde yapı taşları ──
function hd1(text) {
  return new Paragraph({
    heading: HeadingLevel.HEADING_1, alignment: AlignmentType.CENTER,
    children: [new TextRun({ text, bold: true, size: 32, color: PAL.hColor, font: FONT })],
  });
}
function hd2(text) {
  return new Paragraph({
    heading: HeadingLevel.HEADING_2,
    children: [new TextRun({ text, bold: true, size: 30, color: PAL.hColor, font: FONT })],
  });
}
function hd3(text) {
  return new Paragraph({
    heading: HeadingLevel.HEADING_3,
    children: [new TextRun({ text, bold: true, size: 28, color: PAL.hColor, font: FONT })],
  });
}
function bodyP(text) {
  return new Paragraph({
    alignment: AlignmentType.LEFT,
    spacing: { line: 312, after: 120 },
    children: [new TextRun({ text, size: 24, color: "000000", font: FONTB })],
  });
}
function capP(text) {
  return new Paragraph({
    keepNext: true, spacing: { before: 160, after: 80, line: 312 },
    children: [new TextRun({ text, bold: true, size: 21, color: "000000", font: FONTB })],
  });
}
function buildTbl(spec) {
  const widths = spec.w || spec.head.map(() => Math.floor(100 / spec.head.length));
  const headerRow = new TableRow({
    tableHeader: true, cantSplit: true,
    children: spec.head.map((h, i) => new TableCell({
      width: { size: widths[i], type: WidthType.PERCENTAGE },
      shading: { type: ShadingType.CLEAR, fill: PAL.tbl.headerBg },
      margins: { top: 60, bottom: 60, left: 120, right: 120 },
      children: [new Paragraph({ children: [new TextRun({ text: h, bold: true, size: 21, color: PAL.tbl.headerText, font: FONTB })] })],
    })),
  });
  const dataRows = spec.rows.map((r, ri) => new TableRow({
    cantSplit: true,
    children: r.map((cell, i) => new TableCell({
      width: { size: widths[i], type: WidthType.PERCENTAGE },
      shading: { type: ShadingType.CLEAR, fill: ri % 2 === 0 ? "FFFFFF" : PAL.tbl.surface },
      margins: { top: 60, bottom: 60, left: 120, right: 120 },
      children: [new Paragraph({ children: [new TextRun({ text: cell, size: 21, color: "000000", font: FONTB })] })],
    })),
  }));
  return new Table({
    width: { size: 100, type: WidthType.PERCENTAGE },
    borders: {
      top: { style: BorderStyle.SINGLE, size: 2, color: PAL.tbl.headerBg },
      bottom: { style: BorderStyle.SINGLE, size: 2, color: PAL.tbl.headerBg },
      left: NB, right: NB,
      insideHorizontal: { style: BorderStyle.SINGLE, size: 1, color: PAL.tbl.innerLine },
      insideVertical: NB,
    },
    rows: [headerRow, ...dataRows],
  });
}
function olItem(text) {
  return new Paragraph({
    numbering: { reference: "kaynakca", level: 0 },
    spacing: { line: 312, after: 60 },
    children: [new TextRun({ text, size: 22, color: "000000", font: FONTB })],
  });
}

// ── İçerik → gövde öğeleri ──
const bodyChildren = [];
for (const el of C) {
  if (el.t === "h1") bodyChildren.push(hd1(el.x));
  else if (el.t === "h2") bodyChildren.push(hd2(el.x));
  else if (el.t === "h3") bodyChildren.push(hd3(el.x));
  else if (el.t === "p") bodyChildren.push(bodyP(el.x));
  else if (el.t === "cap") bodyChildren.push(capP(el.x));
  else if (el.t === "tbl") { bodyChildren.push(buildTbl(el)); bodyChildren.push(new Paragraph({ spacing: { after: 120 }, children: [] })); }
  else if (el.t === "ol") for (const it of el.items) bodyChildren.push(olItem(it));
}

// ── TOC bölümü ──
const tocChildren = [
  new Paragraph({
    alignment: AlignmentType.CENTER, spacing: { before: 240, after: 240 },
    children: [new TextRun({ text: "İçindekiler", bold: true, size: 32, color: PAL.hColor, font: FONT })],
  }),
  new TableOfContents("İçindekiler", { hyperlink: true, headingStyleRange: "1-3" }),
  new Paragraph({
    spacing: { before: 200 },
      children: [new TextRun({
      text: "Not: Bu içindekiler tablosu alan kodlarıyla üretilmiştir. Düzenlemeden sonra sayfa numaralarının güncel olması için içindekiler tablosuna sağ tıklayıp Alanı Güncelleştir seçeneğini kullanın.",
      italics: true, size: 18, color: "888888", font: FONTB,
    })],
  }),
  // Not: PageBreak yok — gövde ayrı bölüm (SectionType.NEXT_PAGE) olduğundan
  // çift kesme boş sayfa üretir (postcheck blank-pages kuralı).
];

// ── Sayfa numarası / üstbilgi ──
function pageFooter() {
  return new Footer({ children: [new Paragraph({
    alignment: AlignmentType.CENTER,
    children: [new TextRun({ children: [PageNumber.CURRENT], size: 18, color: "808080", font: FONTB })],
  })] });
}
function pageHeader() {
  return new Header({ children: [new Paragraph({
    alignment: AlignmentType.CENTER,
    children: [new TextRun({ text: "Rapor 12 — Sürücüsüz Canlı API İzleme", size: 18, color: "808080", font: FONTB })],
  })] });
}

const pgSize = { width: 11906, height: 16838 };
const pgMargin = { top: 1440, bottom: 1440, left: 1701, right: 1417 };

const doc = new Document({
  creator: "Laptop VMWare Central",
  title: "Sürücüsüz Canlı API İzleme — Rapor 12",
  styles: {
    default: {
      document: {
        run: { font: FONTB, size: 24, color: "000000" },
        paragraph: { spacing: { line: 312 } },
      },
      heading1: {
        run: { font: FONT, size: 32, bold: true, color: PAL.hColor },
        paragraph: { spacing: { before: 360, after: 160, line: 312 }, outlineLevel: 0 },
      },
      heading2: {
        run: { font: FONT, size: 30, bold: true, color: PAL.hColor },
        paragraph: { spacing: { before: 240, after: 120, line: 312 }, outlineLevel: 1 },
      },
      heading3: {
        run: { font: FONT, size: 28, bold: true, color: PAL.hColor },
        paragraph: { spacing: { before: 200, after: 100, line: 312 }, outlineLevel: 2 },
      },
    },
  },
  numbering: {
    config: [{
      reference: "kaynakca",
      levels: [{
        level: 0, format: LevelFormat.DECIMAL, text: "%1.",
        alignment: AlignmentType.LEFT,
        style: { paragraph: { indent: { left: 720, hanging: 360 } } },
      }],
    }],
  },
  sections: [
    { // 1. Kapak — kenar boşluğu 0, alt/üstbilgi yok
      properties: { page: { size: pgSize, margin: { top: 0, bottom: 0, left: 0, right: 0 } } },
      children: buildCoverR1({
        title: "Sürücüsüz Canlı API İzleme",
        subtitle: "VMware Workstation 15.5 Konuk Süreçleri İçin Teknoloji Seçimi, Mimari ve Yol Haritası",
        englishLabel: "AGENTLESS LIVE API TRACING",
        metaLines: [
          "Kapsam: VMware Workstation 15.5 Pro + Windows 10 1909 (build 18363.418)",
          "Malzeme: Laptop_VMWare_Central deposu (v2.4) + 01.12 saha ölçümleri",
          "Hedef: Konuk süreçlerinin API çağrılarını sürücüsüz canlı izlemek",
          "Tarih: 2 Aralık 2026",
        ],
        footerLeft: "Laptop VMWare Central — DEEPWork 12",
        footerRight: "Rapor 12",
      }),
    },
    { // 2. İçindekiler — görünür sayfa numarası yok
      properties: { type: SectionType.NEXT_PAGE, page: { size: pgSize, margin: pgMargin } },
      children: tocChildren,
    },
    { // 3. Gövde — Arapça rakam, 1'den başlar
      properties: {
        type: SectionType.NEXT_PAGE,
        page: { size: pgSize, margin: pgMargin, pageNumbers: { start: 1, formatType: NumberFormat.DECIMAL } },
      },
      headers: { default: pageHeader() },
      footers: { default: pageFooter() },
      children: bodyChildren,
    },
  ],
});

const OUT = "/home/z/my-project/download/Rapor12_Surucusuz_Canli_API_Izleme.docx";
Packer.toBuffer(doc).then((buf) => {
  fs.writeFileSync(OUT, buf);
  console.log("OK", OUT, buf.length, "bayt");
});
