# Security Audit Skill

A Claude Code skill that audits a project against 100 security controls (OWASP Top 10, ASVS, API Top 10), writes reports and an HTML dashboard in Arabic or English, then fixes what you approve and checks again. Best on ABP / ASP.NET Core + Angular; works on other stacks. On macOS/Linux copy `skills/security-audit` to `~/.claude/skills/`.

skill واحدة لـ Claude Code: بتفحص أمان المشروع على 100 معيار (OWASP Top 10 وASVS وAPI Top 10)، وتطلّع تقارير ولوحة HTML، وبعد موافقتك تصلّح وتعيد الفحص.

## التسطيب
محتاجة Node.js وgit.
```powershell
git clone https://github.com/M-Alaa-Shanwani/security-audit-skill.git
cd security-audit-skill
.\install.ps1                         # لكل مشاريعك
.\install.ps1 -Project D:\Path\Repo   # جوه مشروع واحد عشان الفريق كله
```

## الاستخدام
افتح Claude Code في المشروع (جلسة جديدة) واكتب واحدة من دول:

| الأمر | بيعمل إيه |
|---|---|
| `/security-audit` أو "افحص أمان المشروع" | فحص وتقارير، وبعدها يسألك سؤال واحد: نصلّح إيه؟ |
| `/security-audit full` | فحص وإصلاح وإعادة فحص من غير ما يقف يسأل |
| `/security-audit fix` | يكمل الإصلاح من التقارير الموجودة |
| `/security-audit quick` | فحص آلي سريع جدًا |
| `/security-audit diff` | يراجع تغييرات الفرع الحالي بس قبل الـ merge، ومنها الحمايات اللي اتشالت |
| `/security-audit logs <path>` | تحليل هجوم من ملفات logs |
| `/security-audit guard` | قواعد للـ AI وتحذير تلقائي بعد كل تعديل وقبل كل commit |

لو الجلسة وقفت (الـ quota خلصت مثلًا)، اكتب `/security-audit` تاني وهتكمل من مكانها.

## بيطلع إيه (`security-reports/`)
- `…-dashboard.html`: لوحة الأرقام والمقارنة قبل/بعد
- `…-1-before.md` و`…-2-after.md`: الثغرات والحلول، واللي اتغيّر واللي لسه مفتوح
- `…-3-manual-actions.md`: اللي لازم الفريق يعمله بإيده (تغيير أسرار، firewall، …)

التقارير فيها أماكن الثغرات، فماترفعهاش على repo عام.

## الحدود
- مفيش أداة بتضمن اكتشاف كل الثغرات. اللي مااتراجعش بيتكتب عليه كده.
- الإصلاح بيبقى على branch جديد بـ commits محلية. مفيش push ولا نشر، ومفيش اتصال بقاعدة البيانات.
- الموقع مابيتحميش غير بعد النشر وتنفيذ الإجراءات اليدوية.

## للتطوير
`skills/security-audit/scripts`: `scan.js` (الفحص والملخص)، `report.js` (التقارير)، `render-dashboard.js` (اللوحة)، `check-changes.js` (التحذير التلقائي)، `controls.js` (المعايير)، `texts.js` (النصوص الجاهزة).

جزء من أفكار التأكد من الثغرات والتحقق من الإصلاح مستوحى من [Strix](https://github.com/usestrix/strix) (Apache-2.0)، ومكتوب هنا بصياغتنا.
