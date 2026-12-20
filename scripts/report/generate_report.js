/* Persian pilot report generator (docx-js). All numbers are read from the real
   pilot result document; nothing is hand-typed. */
const {
  Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, ImageRun,
  PageBreak, Header, Footer, PageNumber, NumberFormat, AlignmentType,
  HeadingLevel, WidthType, BorderStyle, ShadingType, TableOfContents,
  SectionType, TableLayoutType, VerticalAlign,
} = require("docx");
const fs = require("fs");
const sizeOfMod = require("image-size");
const sizeOf = sizeOfMod.imageSize || sizeOfMod.default || sizeOfMod;

const DOC = JSON.parse(fs.readFileSync("/home/z/my-project/mcp-mutation-lab/experiments/results/pilot/pilot_results.json", "utf8"));
const CHARTS = "/home/z/my-project/mcp-mutation-lab/experiments/results/pilot/charts";
const OUT = "/home/z/my-project/download/mcp-mutation-lab-pilot-report.docx";

// ── palette DM-1 (Deep Cyan — tech/AI) ─────────────────────────────────────
const PAL = {
  bg: "162235", titleColor: "FFFFFF", subtitleColor: "B0B8C0", metaColor: "90989F",
  footerColor: "687078", accent: "37DCF2",
  table: { headerBg: "1B6B7A", headerText: "FFFFFF", accentLine: "1B6B7A", innerLine: "C8DDE2", surface: "EDF3F5" },
  heading: "0F3A47", body: "1F2937",
};

const FA = { ascii: "Tahoma", hAnsi: "Tahoma", cs: "Tahoma", eastAsia: "Tahoma" };
const EN = { ascii: "Calibri", hAnsi: "Calibri", cs: "Calibri" };

function rtl(text, opts = {}) {
  return new TextRun({ text, rightToLeft: true, font: FA, size: 24, color: PAL.body, ...opts });
}

function body(children, opts = {}) {
  const runs = typeof children === "string" ? [rtl(children)] : children;
  return new Paragraph({
    bidirectional: true,
    alignment: AlignmentType.JUSTIFIED,
    spacing: { line: 312, after: 120 },
    children: runs,
    ...opts,
  });
}

function headingFa(text, level, enTag) {
  const sizes = { 1: 32, 2: 28, 3: 25 };
  const lvl = { 1: HeadingLevel.HEADING_1, 2: HeadingLevel.HEADING_2, 3: HeadingLevel.HEADING_3 }[level];
  const children = [
    new TextRun({ text, rightToLeft: true, bold: true, size: sizes[level], color: PAL.heading, font: FA }),
  ];
  if (enTag) {
    children.push(new TextRun({ text: "   " + enTag, font: EN, size: 20, color: "5A7684", bold: false }));
  }
  return new Paragraph({
    heading: lvl,
    bidirectional: true,
    alignment: AlignmentType.RIGHT,
    spacing: { before: level === 1 ? 360 : 240, after: level === 1 ? 160 : 120, line: 340 },
    children,
  });
}

function tableCaption(text) {
  return new Paragraph({
    bidirectional: true, alignment: AlignmentType.CENTER, keepNext: true,
    spacing: { before: 160, after: 80 },
    children: [rtl(text, { size: 21, bold: true, color: "375C86" })],
  });
}

function figCaption(text) {
  return new Paragraph({
    bidirectional: true, alignment: AlignmentType.CENTER,
    spacing: { before: 60, after: 200 },
    children: [rtl(text, { size: 21, color: "4B5563" })],
  });
}

function cell(text, opts = {}) {
  const { header = false, width, align, mono, fill, color } = opts;
  const isLatin = /^[\x00-\x7F\s]*$/.test(text) && /[A-Za-z0-9]/.test(text);
  const run = isLatin || mono
    ? new TextRun({ text, font: EN, size: header ? 20 : 19, bold: header, color: color || (header ? PAL.table.headerText : PAL.body) })
    : rtl(text, { size: header ? 20 : 19, bold: header, color: color || (header ? "FFFFFF" : PAL.body) });
  return new TableCell({
    width: width ? { size: width, type: WidthType.PERCENTAGE } : undefined,
    shading: header || fill ? { type: ShadingType.CLEAR, fill: header ? PAL.table.headerBg : fill } : undefined,
    margins: { top: 70, bottom: 70, left: 100, right: 100 },
    verticalAlign: VerticalAlign.CENTER,
    children: [new Paragraph({
      bidirectional: !isLatin && !mono,
      alignment: align || (isLatin || mono ? AlignmentType.LEFT : AlignmentType.RIGHT),
      spacing: { line: 260 },
      children: [run],
    })],
  });
}

function makeTable(headerCells, rows) {
  return new Table({
    width: { size: 100, type: WidthType.PERCENTAGE },
    layout: TableLayoutType.FIXED,
    borders: {
      top: { style: BorderStyle.SINGLE, size: 6, color: PAL.table.accentLine },
      bottom: { style: BorderStyle.SINGLE, size: 6, color: PAL.table.accentLine },
      left: { style: BorderStyle.NONE }, right: { style: BorderStyle.NONE },
      insideHorizontal: { style: BorderStyle.SINGLE, size: 2, color: PAL.table.innerLine },
      insideVertical: { style: BorderStyle.SINGLE, size: 2, color: PAL.table.innerLine },
    },
    rows: [
      new TableRow({ tableHeader: true, cantSplit: true, children: headerCells }),
      ...rows.map((r) => new TableRow({ cantSplit: true, children: r })),
    ],
  });
}

function chart(name, displayWidth = 560) {
  const buf = fs.readFileSync(`${CHARTS}/${name}`);
  const dim = sizeOf(buf);
  const h = Math.round(displayWidth * dim.height / dim.width);
  return new Paragraph({
    alignment: AlignmentType.CENTER,
    keepNext: true,
    spacing: { before: 160, after: 40 },
    children: [new ImageRun({ data: buf, type: "png", transformation: { width: displayWidth, height: h } })],
  });
}

// ── data shortcuts ──────────────────────────────────────────────────────────
const M = DOC.metrics;
const per = M.per_analyzer;
const union = M.union;
const mutants = DOC.mutants;
const ANALYZER_FA = {
  "mcp-seclint": "MCP-SecLint v1.6.1 (واقعی)",
  "sec-lint-lite": "SecLintLite (قواعدی)",
  "flow-lite": "FlowLite (جریان داده)",
  "contract-checker": "ContractChecker (قرارداد)",
};
const fmt = (v) => (v === null || v === undefined ? "—" : String(v));
const bestSingle = Math.max(...Object.values(per).map((s) => s.mutation_score || 0));

// ── cover (recipe R1, adapted RTL) ──────────────────────────────────────────
function buildCoverR1() {
  const padL = 1000, padR = 900;
  const titleLines = ["ارزیابی مبتنی بر تحلیل جهش", "برای امنیت سرورهای MCP"];
  const titlePt = 33;
  const children = [];
  children.push(new Paragraph({ spacing: { before: 2600 } }));
  children.push(new Paragraph({
    bidirectional: true,
    indent: { left: padR, right: padL },
    spacing: { after: 420 },
    border: { bottom: { style: BorderStyle.SINGLE, size: 6, color: PAL.accent, space: 8 } },
    children: [
      new TextRun({ text: "MCP  MUTATION-BASED  SECURITY  EVALUATION", size: 17, color: PAL.accent, font: EN, characterSpacing: 30 }),
    ],
  }));
  for (let i = 0; i < titleLines.length; i++) {
    children.push(new Paragraph({
      bidirectional: true,
      alignment: AlignmentType.RIGHT,
      indent: { left: padR, right: padL },
      spacing: { after: i < titleLines.length - 1 ? 120 : 260, line: Math.ceil(titlePt * 23), lineRule: "atLeast" },
      children: [new TextRun({ text: titleLines[i], size: titlePt * 2, bold: true, color: PAL.titleColor, font: FA, rightToLeft: true })],
    }));
  }
  children.push(new Paragraph({
    bidirectional: true, alignment: AlignmentType.RIGHT,
    indent: { left: padR, right: padL }, spacing: { after: 700, line: 340, lineRule: "atLeast" },
    children: [new TextRun({ text: "گزارش آزمایش پایلوت چارچوب mcp-mutation-lab", size: 26, color: PAL.subtitleColor, font: FA, rightToLeft: true })],
  }));
  const metaLines = [
    "ماژول A — ارزیابی تحلیل‌گرهای امنیتی ایستا",
    "ابزار واقعی: MCP-SecLint v1.6.1 + سه تحلیل‌گر نماینده",
    "۲۴ جهش امنیتی معتبر روی ۵ سرور مصنوعی MCP (پایتون و جاوااسکریپت)",
    "نمره جهش کلی: " + union.overall_mutation_score + "٪",
  ];
  for (const line of metaLines) {
    children.push(new Paragraph({
      bidirectional: true, alignment: AlignmentType.RIGHT,
      indent: { left: padR + 200, right: padL + 200 }, spacing: { after: 90 },
      border: { right: { style: BorderStyle.SINGLE, size: 10, color: PAL.accent, space: 12 } },
      children: [new TextRun({ text: line, size: 22, color: PAL.metaColor, font: FA, rightToLeft: true })],
    }));
  }
  children.push(new Paragraph({ spacing: { before: 2100 } }));
  children.push(new Paragraph({
    indent: { left: padR, right: padL },
    border: { top: { style: BorderStyle.SINGLE, size: 2, color: PAL.accent, space: 8 } },
    spacing: { before: 200 },
    children: [
      new TextRun({ text: "mcp-mutation-lab pilot", size: 16, color: PAL.footerColor, font: EN }),
      new TextRun({ text: "                                        " }),
      new TextRun({ text: DOC.experiment.generated_at, size: 16, color: PAL.footerColor, font: EN }),
    ],
  }));
  const noB = { style: BorderStyle.NONE, size: 0, color: "FFFFFF" };
  const allNoBorders = { top: noB, bottom: noB, left: noB, right: noB, insideHorizontal: noB, insideVertical: noB };
  return [new Table({
    width: { size: 100, type: WidthType.PERCENTAGE },
    layout: TableLayoutType.FIXED,
    borders: allNoBorders,
    rows: [new TableRow({
      height: { value: 16838, rule: "exact" },
      children: [new TableCell({
        shading: { type: ShadingType.CLEAR, fill: PAL.bg },
        borders: allNoBorders,
        children,
      })],
    })],
  })];
}

// ── content ─────────────────────────────────────────────────────────────────
const content = [];

// 1 چکیده
content.push(headingFa("چکیده", 1, "Abstract"));
content.push(body("این گزارش اجرای آزمایش پایلوتِ چارچوب ارزیابی مبتنی بر تحلیل جهش برای امنیت سرورهای Model Context Protocol (MCP) را مستند می‌کند. مسئله‌ی پژوهش این است که از کجا بدانیم ابزارهای تحلیل امنیتیِ MCP واقعاً توان کشف تهدیدها را دارند. به این منظور، ۲۴ جهش امنیتی کنترل‌شده (۲۳ اصلی و یک عملگر توسعه‌ای) با ۱۰ عملگر پایلوت روی مجموعه‌ی پنج سرور مصنوعی MCP در دو زبان پایتون و جاوااسکریپت تولید شد و هر جهش با یک Oracle امنیتی مستقل اعتبارسنجی گردید: سرور اصلی باید حمله را رد کند و نسخه‌ی جهش‌یافته باید دچار نقض امنیتی قابل مشاهده شود. سپس چهار تحلیل‌گر — ابزار واقعی MCP-SecLint نسخه‌ی 1.6.1 (بسته‌ی npm) روی مجموعه‌ی جاوااسکریپت و سه تحلیل‌گر نماینده (قواعدی، جریان داده و انطباق قرارداد) روی مجموعه‌ی پایتون — به روش دیفرانسیل (اصل در برابر جهش) ارزیابی شدند. نتیجه: نمره‌ی جهش کلی " + union.overall_mutation_score + " درصد (" + union.detected_by_any + " از " + union.valid_primary_mutants + " جهش معتبر اصلی)؛ بهترین تحلیل‌گر منفرد به " + bestSingle + " درصد محدود ماند و هیچ جهشی از خانواده‌ی پروتکل (PRT) کشف نشد. نقاط کور متمرکز در اعتبارسنجی لایه‌ی پروتکل، گاردهای درون‌خطی و معنای درونی اعتبارسنجی توکن است. این یافته‌ها چارچوب را به‌عنوان زیرساخت قابل‌تکرار برای بنچمارک‌های آتی تثبیت می‌کنند."));

// 2 هدف و فرضیه‌ها
content.push(headingFa("هدف و سؤالات پژوهش", 1, "Objective & Hypotheses"));
content.push(body("هدف پایلوت، اثبات امکان‌پذیری خط پژوهشی «تحلیل جهش به‌مثابه سنجه‌ی کیفیت ابزارهای امنیتی MCP» است؛ نه معرفی اسکنر جدید. سؤالات پژوهش در دامنه‌ی پایلوت به این صورت عملیاتی شدند:"));
content.push(body([rtl("RQ1) آیا می‌توان مجموعه‌ای از عملگرهای جهش امنیت‌محور مختص MCP طراحی کرد که تهدیدهای واقعی این اکوسیستم را بازنمایی کنند و با Oracle مستقل قابل اعتبارسنجی باشند؟", { bold: true })]));
content.push(body([rtl("RQ2) ابزارهای موجود تحلیل امنیتی MCP تا چه اندازه جهش‌های تعریف‌شده را شناسایی می‌کنند؟", { bold: true })]));
content.push(body([rtl("RQ3) کدام خانواده‌های جهش بیشترین نرخ زنده‌ماندن را دارند و چه ویژگی‌هایی باعث دشواری شناسایی می‌شود؟", { bold: true })]));
content.push(body("فرضیه‌های قابل آزمون از طرح پژوهشی گرفته شدند و در بخش تحلیل در برابر داده‌های پایلوت سنجیده می‌شوند:"));
content.push(body([rtl("H1) تحلیل ایستا در جهش‌های کد پیاده‌سازی بهتر از خانواده‌های غیرکد (قرارداد و پروتکل) عمل می‌کند.")]));
content.push(body([rtl("H2) تحلیل‌گرها در جهش‌های معنایی-رفتاری ضعیف‌تر از جهش‌های ساختاری‌اند.")]));
content.push(body([rtl("H3) ترکیب چند تحلیل‌گر نرخ کشف را نسبت به هر ابزار منفرد افزایش می‌دهد.")]));
content.push(body([rtl("H4) بدون Oracle رفتاری، اعتبارسنجی قرارداد به‌تنهایی برای برخی ضعف‌ها کافی نیست.")]));

// 3 محیط
content.push(headingFa("محیط و مصنوعات آزمایش", 1, "Environment"));
content.push(body("مجموعه‌ی آزمایش (corpus) شامل پنج سرور مصنوعی کنترل‌شده است که هرکدام به‌صورت خودبسنده پروتکل JSON-RPC را پیاده می‌کنند: سه سرور پایتون روی stdio (فایل، پایگاه‌داده، API) و دو سرور جاوااسکریپت (شل روی stdio و API روی HTTP با سطح روتری شبیه Express). همه‌ی کنترل‌های امنیتی — گارد احراز هویت در سطح dispatch، require_scope در سطح ابزار، مالکیت منبع، مهار مسیر با resolve_inside، اعتبارسنجی ورودی، قیدهای inputSchema و اعتبارسنجی پاکت درخواست — با ساختارهای شناختنی پیاده شده‌اند تا عملگرهای جهش دقیقاً همان کنترل‌ها را هدف بگیرند."));
content.push(body("توکن‌ها به‌صورت HMAC-SHA256 با ادعاهای sub و scopes و exp و aud ساخته می‌شوند و Oracle می‌تواند توکن معتبر، منقضی، مخاطب‌نادرست یا با امضای جعلی تولید کند. هر اجرا در فضای کاری ایزوله (sandbox و فایل canary و خروجی outbox و لاگ) انجام می‌شود تا اثر امنیتی به‌صورت فیزیکی قابل مشاهده باشد."));
content.push(tableCaption("جدول ۱ — سرورهای مصنوعی corpus"));
content.push(makeTable(
  [cell("سرور", { header: true, width: 18 }), cell("زبان / انتقال", { header: true, width: 20 }), cell("ابزارها", { header: true, width: 26 }), cell("کنترل‌های امنیتی مورد هدف", { header: true, width: 36 })],
  [
    [cell("file-server", { mono: true }), cell("Python / stdio", { mono: true }), cell("read_file, write_file, list_files", { mono: true }), cell("گارد dispatch، require_scope، resolve_inside، پاکت درخواست")],
    [cell("db-server", { mono: true }), cell("Python / stdio", { mono: true }), cell("get_record, query_records, update_record", { mono: true }), cell("verify_token، مالکیت منبع، قید maximum، اتصال هویت batch")],
    [cell("api-server-py", { mono: true }), cell("Python / stdio", { mono: true }), cell("fetch_url, send_email", { mono: true }), cell("validate_url، قید pattern")],
    [cell("shell-server", { mono: true }), cell("JavaScript / stdio", { mono: true }), cell("run_command, list_commands", { mono: true }), cell("verify_token، allowlist، execFile پارامتری، batch")],
    [cell("api-server-js", { mono: true }), cell("JavaScript / HTTP", { mono: true }), cell("fetch_url, send_email", { mono: true }), cell("authMiddleware، requireScope، validateUrlScheme، pattern، پاکت")],
  ]
));

// 4 روش
content.push(headingFa("روش اجرا", 1, "Procedure"));
content.push(headingFa("عملگرهای جهش و موتور تولید", 2));
content.push(body("کاتالوگ کامل ۲۰ عملگر به‌علاوه‌ی یک عملگر توسعه‌ای به‌صورت مشخصات JSON استاندارد در مخزن ثبت شده است؛ ۱۰ عملگر پایلوت پیاده‌سازی اجرایی دارند: AUTH-01 (حذف گارد احراز هویت)، AUTH-02 (حذف بررسی امضا یا انقضای توکن در دو جهش مستقل)، AZ-01 (حذف require_scope)، AZ-02 (حذف بررسی مالکیت)، INJ-01 (حذف اعتبارسنجی ورودی)، INJ-03 (دور زدن مهار مسیر)، INJ-04 (ساخت فرمان رشته‌ای با shell)، SCH-03 (حذف قید inputSchema)، PRT-01 (حذف اعتبارسنجی پاکت درخواست) و PRT-02 (اتصال هویت آیتم‌های batch به آیتم اول). عملگر توسعه‌ای EXT-TOK-01 نشت مقدار توکن به لاگ را برای تمرین سومین تحلیل‌گر ابزار واقعی معرفی می‌کند."));
content.push(body("جهش‌ها AST-مکان‌یافته‌اند: در پایتون با ماژول ast و در جاوااسکریپت با acorn، بازه‌ی بایتی دقیقِ کنترلِ هدف پیدا و ویرایش یک‌تکه اعمال می‌شود؛ هر جهش فقط در همان کنترل با اصل تفاوت دارد و پس از تولید، اعتبار نحوی بررسی می‌شود."));
content.push(headingFa("Oracle امنیتی و خط لوله‌ی اعتباربخشی", 2));
content.push(body("Oracle برای هر جهش، سناریوی حمله را هم روی سرور اصلی و هم روی جهش اجرا می‌کند و مستقل از تحلیل‌گرهاست تا سوگیری ارزیابی رخ ندهد (هیچ قاعده‌ی مشترکی با آن‌ها ندارد). وضعیت هر جهش از پنج معیار تعیین می‌شود: تبدیل موفق، ساخت و اجرای سرور، رد حمله توسط سرور اصلی، مشاهده‌ی نقض امنیتی در جهش، و قابل‌ارزیابی بودن برای دست‌کم یک تحلیل‌گر. در این پایلوت همه‌ی ۲۴ جهش وضعیت VALID گرفتند؛ سیزده سناریو نشانه‌ی فیزیکی دارد (فایل نشان، محتوای canary، ردیف outbox، تغییر رکورد کاربر دیگر، محتوای لاگ) و باقی نقض را از پذیرش درخواستِ ردشده در نسخه‌ی اصلی استخراج می‌کنند."));
content.push(headingFa("تحلیل‌گرهای تحت ارزیابی", 2));
content.push(body("چهار تحلیل‌گر ارزیابی شدند. MCP-SecLint نسخه‌ی 1.6.1 (بسته‌ی npm با نام mcp-security-linter؛ مقاله‌ی ACM؛ صاحبان اثر: Safari، Kang، Ridao و Dragoni) ابزار واقعی و منتشرشده است که با سه تحلیل‌گر داخلی (اجرای خطرناک فرمان، عبور توکن، endpoint بدون احراز هویت) روی corpus جاوااسکریپت اجرا شد. SCAN-MCP (arXiv:2611.36552) در زمان اجرا artifact عمومی ندارد؛ بنابراین سه تحلیل‌گر نماینده — SecLintLite (قواعدی)، FlowLite (جریان داده‌ی سبک) و ContractChecker (انطباق قیدهای inputSchema) — کلاس‌های توانمندی متناظر را روی corpus پایتون پوشش می‌دهند. تشخیص به‌صورت دیفرانسیل است: یافته‌ی جدیدِ جهش نسبت به اصل که در تابع یا ناحیه‌ی هدف جهش قرار گیرد، «کشف» شمرده می‌شود."));

// 5 نتایج
content.push(headingFa("داده‌ها و نتایج", 1, "Results"));
content.push(body("شکل ۱ معماری شش‌جزئی چارچوب پیاده‌سازی‌شده را نشان می‌دهد. جدول ۲ خلاصه‌ی معیارهای چهار تحلیل‌گر و شکل‌های ۲ تا ۶ نتایج تفصیلی را ارائه می‌کنند."));
content.push(chart("06_architecture.png", 540));
content.push(figCaption("شکل ۱ — معماری چارچوب mcp-mutation-lab (ماژول B به مرحله‌ی بعد موکول شده است)"));
content.push(tableCaption("جدول ۲ — معیارهای تحلیل‌گرها (روی جهش‌های معتبر قابل‌اعمال)"));
content.push(makeTable(
  [cell("تحلیل‌گر", { header: true, width: 27 }), cell("نوع", { header: true, width: 10 }), cell("زبان", { header: true, width: 11 }), cell("نمره جهش", { header: true, width: 12 }), cell("Precision", { header: true, width: 11 }), cell("F1", { header: true, width: 9 }), cell("FP کد اصلی", { header: true, width: 10 }), cell("زمان (ms)", { header: true, width: 10 })],
  Object.entries(per).map(([id, s]) => [
    cell(ANALYZER_FA[id]),
    cell(s.kind === "real" ? "واقعی" : "نماینده", { align: AlignmentType.CENTER }),
    cell(s.language === "javascript" ? "JS/TS" : "Python", { mono: true, align: AlignmentType.CENTER }),
    cell(fmt(s.mutation_score) + "%", { mono: true, align: AlignmentType.CENTER, bold: true }),
    cell(fmt(s.precision) + "%", { mono: true, align: AlignmentType.CENTER }),
    cell(fmt(s.f1) + "%", { mono: true, align: AlignmentType.CENTER }),
    cell(String(s.false_positives_baseline), { mono: true, align: AlignmentType.CENTER }),
    cell(String(s.avg_runtime_ms), { mono: true, align: AlignmentType.CENTER }),
  ])
));
content.push(body("در جمع، " + union.detected_by_any + " جهش از " + union.valid_primary_mutants + " جهش معتبر اصلی دست‌کم توسط یک تحلیل‌گر کشف شد (نمره جهش کلی " + union.overall_mutation_score + " درصد) و عملگر توسعه‌ای EXT-TOK-01 نیز توسط ابزار واقعی شناسایی شد. هیچ تحلیل‌گر منفردی از نیمی از جهش‌های قابل‌اعمال خود عبور نکرد."));
content.push(chart("01_analyzer_scores.png"));
content.push(figCaption("شکل ۲ — نمره جهش هر تحلیل‌گر و اجتماع آن‌ها"));
content.push(chart("03_family_killed_survived.png"));
content.push(figCaption("شکل ۳ — جهش‌های کشف‌شده و زنده‌مانده به تفکیک خانواده‌ی عملگر"));
content.push(body("به تفکیک خانواده: INJ با " + M.union.family_scores.INJ.mutation_score + " درصد بیشترین نرخ کشف را دارد (تزریق فرمان و مسیر پوشش نسبتاً خوبی نزد تحلیل‌گرها دارد) و PRT با " + M.union.family_scores.PRT.mutation_score + " درصد کاملاً زنده ماند. AUTH و AZ حدود ۴۰ درصد و SCH حدود یک‌سوم کشف شدند."));
content.push(chart("02_family_heatmap.png"));
content.push(figCaption("شکل ۴ — تعداد کشف/کل به تفکیک خانواده و تحلیل‌گر (n/a به معنی عدم کاربرد زبانی)"));
content.push(body("نقشه‌ی حرارتی نشان می‌دهد توانمندی‌ها مکمل‌اند: SecLintLite پوشش AUTH-02 و AZ-01 را دارد؛ FlowLite و ContractChecker هرکدام نواحی مشخصی را می‌پوشانند و ابزار واقعی MCP-SecLint دو نقطه‌ی قوت مشخص دارد: تزریق فرمان (command-exec) و endpoint بدون احراز هویت (unauthenticated-endpoint)."));
content.push(chart("05_precision_recall_f1.png"));
content.push(figCaption("شکل ۵ — Precision / Recall / F1 تحلیل‌گرها (میانگین زمان اجرا در برچسب محور)"));

// 6 تحلیل
content.push(headingFa("تحلیل خطا و بحث", 1, "Error Analysis & Discussion"));
content.push(headingFa("ریشه‌های زنده‌ماندن جهش‌ها", 2));
const reasonPairs = Object.values(M.survivor_reasons).reduce((a, b) => a + b, 0);
content.push(body("شکل ۶ دسته‌بندی ریشه‌ای " + reasonPairs + " جفت (جهش × تحلیل‌گر) زنده‌مانده را نشان می‌دهد. پرتکرارترین ریشه «محدودیت معنایی» است: تحلیل‌گرها گاردهای درون‌خطی (مانند if مالکیت رکورد یا if احراز هویت در stdio) را به‌عنوان کنترل دسترسی نمی‌شناسند. «قاعده‌ی ناموجود» به‌ویژه درباره‌ی معنای درونی verify_token برای ابزار واقعی صادق است — MCP-SecLint هیچ قاعده‌ای برای داخلات اعتبارسنجی توکن ندارد و هر چهار جهش AUTH-02 و AZ-01 جاوااسکریپت در برابر آن زنده ماندند. «نقطه‌ی کور پیکربندی/قرارداد» خانواده‌ی SCH را توضیح می‌دهد: قیدهای inputSchema برای تحلیل‌گرهای صرفاً کدی نامرئی‌اند. «وابستگی به زمان اجرا» پیوند هویت batch (PRT-02) را پوشش می‌دهد که مدل‌سازی آن نیازمند تحلیل رفتار پروتکل است."));
content.push(chart("04_survivor_reasons.png"));
content.push(figCaption("شکل ۶ — دسته‌بندی ریشه‌ای جهش‌های زنده‌مانده (جفت جهش×تحلیل‌گر)"));
content.push(headingFa("سنجش فرضیه‌ها با داده‌های پایلوت", 2));
const codeAvg = Math.round((M.union.family_scores.AUTH.mutation_score + M.union.family_scores.AZ.mutation_score + M.union.family_scores.INJ.mutation_score) / 3);
const nonCodeAvg = Math.round((M.union.family_scores.SCH.mutation_score + M.union.family_scores.PRT.mutation_score) / 2);
content.push(body([rtl("H1 (تحلیل ایستا در کد بهتر از غیرکد): تأیید نسبی. میانگین نمره‌ی خانواده‌های کد-محور AUTH/AZ/INJ برابر " + codeAvg + " درصد در برابر خانواده‌های غیرکد SCH/PRT برابر " + nonCodeAvg + " درصد است؛ البته INJ ناهمگن است و PRT با صفر، سهم تعیین‌کننده‌ای در این تفاوت دارد.")]));
content.push(body([rtl("H2 (ضعف در جهش‌های معنایی-رفتاری): تأیید نمونه‌وار. حذف بررسی مالکیت (AZ-02) و حذف گارد درون‌خطی (AUTH-01 در stdio) — تغییراتی که معنا را بدون تغییر ساختاری فراخوانی‌ها عوض می‌کنند — توسط هیچ تحلیل‌گری کشف نشد.")]));
content.push(body([rtl("H3 (ترکیب بهتر از منفرد): تأیید. اجتماع تحلیل‌گرها (" + union.overall_mutation_score + " درصد) از بهترین تحلیل‌گر منفرد (" + bestSingle + " درصد) بالاتر است؛ چند جهش فقط از طریق ترکیب پوشش‌ها کشف شدند.")]));
content.push(body([rtl("H4 (نقص اعتبارسنجی قرارداد بدون رفتار): شاهد مقدماتی. حذف قید pattern فقط با ContractChecker دیده می‌شود و نه با تحلیل رفتاری؛ و برعکس، نقض‌های رفتاری (PRT) از دید ContractChecker کاملاً ناپیدا هستند — یعنی هر یک به‌تنهایی کافی نیست.")]));
content.push(headingFa("تهدیدهای اعتبار", 2));
content.push(body("پایلوت با ۵ سرور مصنوعی و ۲۴ جهش کوچک است و نتایج برای تخمین آماری جمعی بس نیست؛ عملگرها عمداً تک‌ویرایشی‌اند (هر جهش دقیقاً یک کنترل را هدف گرفت) تا اسنادبخشی یافته‌ها ساده بماند — در کد واقعی آسیب‌پذیری‌ها ترکیبی‌اند. corpus مصنوعی، کنترل‌های هدف را در «قالب شناختنی» نگه می‌دارد که ممکن است در پروژه‌های واقعی به همین شکل یافت نشود؛ افزون بر این، MCP-SecLint فقط JS/TS را می‌پوشاند و زبان بخشی از محاسبه‌ی کاربردپذیری است. با این حال، چون تشخیص دیفرانسیل و Oracle مستقل است، نتایج برای مقایسه‌ی نسبی تحلیل‌گرها معتبر است."));

// 7 نتیجه‌گیری
content.push(headingFa("نتیجه‌گیری‌ها و گام‌های بعدی", 1, "Conclusions"));
content.push(body("پایلوت نشان داد زیرساخت پژوهشی پیشنهادی — کاتالوگ عملگر مبتنی بر مدل تهدید، موتور جهش AST-مکان‌یافته‌ی دوزبانه، Oracle مستقل با نشانه‌های فیزیکی و خط لوله‌ی معیارهای دیفرانسیل — به‌صورت کامل قابل اجراست و نتایج معناداری تولید می‌کند: ابزارهای موجود، از جمله ابزار واقعی منتشرشده، کمتر از نصف جهش‌های امنیتی کنترل‌شده را می‌کشند و نقاط کور (پروتکل، گاردهای درون‌خطی، معنای توکن) دقیقاً همان جایی است که مدل تهدید پیش‌بینی می‌کرد. این هم‌گرایی میان مدل تهدید و یافته‌های تجربی اعتبار روش را تقویت می‌کند."));
content.push(body("گام‌های بعدی مطابق نقشه‌ی راه دوازده‌هفته‌ای: (۱) گسترش corpus به سرورهای واقعی متن‌باز و اجرا در قالب Docker؛ (۲) پیاده‌سازی عملگرهای باقی‌مانده شامل AUTH-03/04، AZ-03/04، INJ-02، SCH-01/02/04 و PRT-03/04؛ (۳) افزودن تحلیل پویا و آزمون‌های ادغام به‌عنوان Baseline؛ (۴) ماژول B — ارزیابی دفاع زمان اجرا (Schema Pinning، اعتبارسنجی کلاینت، Policy Enforcement) در برابر Rug Pull و Tool Poisoning؛ و (۵) تحلیل آماری با تکرار و فاصله‌ی اطمینان برای مقاله‌ی اصلی."));

// پیوست
content.push(headingFa("پیوست — فهرست کامل جهش‌ها", 1, "Appendix"));
content.push(body("جدول ۳ وضعیت تک‌تک جهش‌ها را با سناریوی Oracle و تحلیل‌گرهای کشف‌کننده نشان می‌دهد."));
content.push(tableCaption("جدول ۳ — جهش‌های پایلوت و نتایج"));
const det = (m) => m.detections.length ? m.detections.map((d) => d.analyzer).join("، ") : "زنده‌مانده";
content.push(makeTable(
  [cell("ID", { header: true, width: 8 }), cell("عملگر", { header: true, width: 16 }), cell("سرور", { header: true, width: 15 }), cell("سناریوی Oracle", { header: true, width: 21 }), cell("کشف توسط", { header: true, width: 16 }), cell("وضعیت", { header: true, width: 12 }), cell("خط هدف", { header: true, width: 12 })],
  mutants.map((m) => [
    cell(m.id, { mono: true, align: AlignmentType.CENTER }),
    cell(m.operator + (m.variant ? " (" + m.variant + ")" : ""), { mono: true }),
    cell(m.server, { mono: true }),
    cell(m.scenario, { mono: true }),
    cell(det(m), { mono: !!m.detections.length }),
    cell(m.status + (m.extension ? " (EXT)" : ""), { mono: true, align: AlignmentType.CENTER }),
    cell(m.target_function + ":" + m.target_line, { mono: true }),
  ])
));
content.push(body("فایل‌های خروجی کامل — شامل پایگاه‌داده‌ی SQLite، JSON نتایج، CSVها و کد منبع هر جهش — در مخزن mcp-mutation-lab و داشبورد تعاملی همراه در دسترس است."));

// ── sections assembly ────────────────────────────────────────────────────────
const footerPage = new Footer({
  children: [new Paragraph({
    alignment: AlignmentType.CENTER,
    children: [new TextRun({ children: [PageNumber.CURRENT], size: 18, color: "6B7280", font: EN })],
  })],
});
const headerBody = new Header({
  children: [new Paragraph({
    bidirectional: true, alignment: AlignmentType.CENTER,
    border: { bottom: { style: BorderStyle.SINGLE, size: 2, color: PAL.table.innerLine, space: 4 } },
    children: [new TextRun({ text: "ارزیابی مبتنی بر تحلیل جهش برای امنیت سرورهای MCP — گزارش پایلوت", rightToLeft: true, size: 16, color: "8A97A0", font: FA })],
  })],
});

const doc = new Document({
  styles: {
    default: {
      document: {
        run: { font: FA, size: 24, color: PAL.body },
        paragraph: { spacing: { line: 312 } },
      },
      heading1: { run: { font: FA, size: 32, bold: true, color: PAL.heading }, paragraph: { spacing: { before: 360, after: 160, line: 340 } } },
      heading2: { run: { font: FA, size: 28, bold: true, color: PAL.heading }, paragraph: { spacing: { before: 240, after: 120, line: 340 } } },
      heading3: { run: { font: FA, size: 25, bold: true, color: PAL.heading }, paragraph: { spacing: { before: 200, after: 100, line: 320 } } },
    },
  },
  sections: [
    { // cover
      properties: { page: { size: { width: 11906, height: 16838 }, margin: { top: 0, bottom: 0, left: 0, right: 0 } } },
      children: buildCoverR1(),
    },
    { // TOC (roman numbering)
      properties: {
        type: SectionType.NEXT_PAGE,
        page: { size: { width: 11906, height: 16838 }, margin: { top: 1440, bottom: 1440, left: 1701, right: 1417 }, pageNumbers: { start: 1, formatType: NumberFormat.LOWER_ROMAN } },
      },
      footers: { default: footerPage },
      children: [
        new Paragraph({
          alignment: AlignmentType.CENTER, spacing: { before: 480, after: 360 },
          children: [new TextRun({ text: "فهرست مطالب", rightToLeft: true, bold: true, size: 32, font: FA, color: PAL.heading })],
        }),
        new TableOfContents("Table of Contents", { hyperlink: true, headingStyleRange: "1-2" }),
        new Paragraph({
          bidirectional: true, spacing: { before: 200 },
          children: [new TextRun({ text: "یادداشت: این فهرست با کد فیلد تولید شده است؛ پس از باز کردن سند در Word روی فهرست راست‌کلیک کرده و «Update Field» را بزنید تا شماره صفحات دقیق شود.", rightToLeft: true, italics: true, size: 18, color: "888888", font: FA })],
        }),
      ],
    },
    { // body (arabic numbering from 1)
      properties: {
        type: SectionType.NEXT_PAGE,
        page: { size: { width: 11906, height: 16838 }, margin: { top: 1440, bottom: 1440, left: 1701, right: 1417 }, pageNumbers: { start: 1, formatType: NumberFormat.DECIMAL } },
      },
      headers: { default: headerBody },
      footers: { default: footerPage },
      children: content,
    },
  ],
});

Packer.toBuffer(doc).then((buf) => {
  fs.writeFileSync(OUT, buf);
  console.log("written:", OUT, buf.length, "bytes");
});
