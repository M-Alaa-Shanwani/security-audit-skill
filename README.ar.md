# Security Audit Skill

[English](README.md)

skill واحدة لـ Claude Code: بتفحص أمان المشروع على 100 معيار (OWASP Top 10 وASVS وAPI Top 10)، وتطلّع تقارير ولوحة HTML، وبعد موافقتك تصلّح وتعيد الفحص.

## التسطيب
محتاجة Node.js وgit.
```powershell
git clone https://github.com/M-Alaa-Shanwani/security-audit-skill.git
cd security-audit-skill
.\install.ps1                         # لكل مشاريعك
.\install.ps1 -Project D:\Path\Repo   # جوه مشروع واحد عشان الفريق كله
```

أو من غير تحميل: `npx skills add M-Alaa-Shanwani/security-audit-skill --skill security-audit --global`

على macOS/Linux ممكن تنسخ `skills/security-audit` لـ `~/.claude/skills/`.

## الاستخدام
افتح Claude Code في المشروع (جلسة جديدة) واكتب واحدة من دول:

| الأمر | بيعمل إيه |
|---|---|
| `/security-audit` أو "افحص أمان المشروع" | فحص وتقارير، وبعدها يسألك سؤال واحد: نصلّح إيه؟ |
| `/security-audit deep` | نفس الفحص، ومعاه مراجعة كل method ممكن يتوصلها وقراية الملفات الحساسة كاملة. أطول وبياخد quota أكتر |
| `/security-audit full` | فحص `deep` وبعده إصلاح وإعادة فحص من غير ما يقف يسأل |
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
- مفيش أداة بتضمن اكتشاف كل الثغرات. اللي مااتراجعش بيتكتب عليه كده، وكل معيار متطبق مكتوب جنبه اتحكم عليه إزاي: مختبر، أو كوده اتقرا، أو نمط بس.
- الإصلاح بيبقى على branch جديد بـ commits محلية. مفيش push ولا نشر، ومفيش اتصال بقاعدة البيانات.
- أي إصلاح ممكن يوقف شغل موظفين أو تطبيق موبايل أو جهة تانية بيطلع لك سؤال الأول، ومابيتعملش غير بعد ردك، حتى مع `full`.
- مابتضيفش بوتات أو CI أو hooks (زي Dependabot) غير لو طلبتها أو أكدت عليها.
- الموقع مابيتحميش غير بعد النشر وتنفيذ الإجراءات اليدوية.

## للتطوير
`skills/security-audit/scripts`: `scan.js` (الفحص والملخص)، `methods.js` (مراجعة الـ methods)، `report.js` (التقارير)، `render-dashboard.js` (اللوحة)، `check-changes.js` (التحذير التلقائي)، `controls.js` (المعايير)، `texts.js` (النصوص الجاهزة). الاختبارات: `node --test tests/skill.test.mjs`.

جزء من أفكار التأكد من الثغرات والتحقق من الإصلاح مستوحى من [Strix](https://github.com/usestrix/strix) (Apache-2.0)، ومكتوب هنا بصياغتنا.

## الرخصة
[MIT](LICENSE)
