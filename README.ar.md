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
| `/security-audit live http://localhost:<port>` | يجرب التطبيق وهو شغال على جهازك بقاعدة بيانات تجريبية: إيه المفتوح، والعميل يقدر يوصل لإيه، وهل عميل يقدر يشوف بيانات عميل تاني |
| `/security-audit server` | يديك سكريبت قراية بس تشغله على سيرفر Windows/IIS، ويراجع نتيجته |
| `/security-audit logs <path>` | تحليل هجوم من ملفات logs |
| `/security-audit triage <file>` | يراجع نتايج أداة فحص تانية (ملف SARIF) على الكود: حقيقي، أو إنذار كاذب، أو مش متأكدين |
| `/security-audit guard` | قواعد للـ AI وتحذير تلقائي بعد كل تعديل وقبل كل commit |
| `/security-audit guard ci` | مراجعة تلقائية لكل pull request على GitHub. الـ AI بيشتغل بس لو التغيير لمس حاجة حساسة |

لو الجلسة وقفت (الـ quota خلصت مثلًا)، اكتب `/security-audit` تاني وهتكمل من مكانها.

## بيطلع إيه (`security-reports/`)
- `…-dashboard.html`: لوحة الأرقام والمقارنة قبل/بعد
- `…-1-before.md` و`…-2-after.md`: الثغرات والحلول، واللي اتغيّر واللي لسه مفتوح
- `…-3-manual-actions.md`: اللي لازم الفريق يعمله بإيده (تغيير أسرار، firewall، …)
- `data/findings.sarif`: نفس الثغرات بصيغة يفتحها GitHub ومحرر الكود

كل ثغرة خطيرة مكتوب جنبها مين يقدر يستغلها، وتقرير بعد الإصلاح بيقول إيه اللي هيتغير على الموظفين والعملاء.

التقارير فيها أماكن الثغرات، فالـ skill بتخليها بره git غير لو الفريق بيرفعها أصلًا.

## استهلاك الـ quota
السكريبتات هي اللي بتفحص وبتكتب التقارير، فالفحص بيفضل قصير. الـ agents المساعدة بتشتغل في تلات أماكن بس: قراية المشروع الكبير في `deep` من غير ما المحادثة الأساسية تتقل، ومحاولة نفي الثغرات الخطيرة، ومراجعة الإصلاحات. لو مش عايزها، قول "من غير agents مساعدة".

## الحدود
- مفيش أداة بتضمن اكتشاف كل الثغرات. اللي مااتراجعش بيتكتب عليه كده، وكل معيار متطبق مكتوب جنبه اتحكم عليه إزاي: مختبر، أو كوده اتقرا، أو نمط بس.
- الإصلاح بيبقى على branch جديد بـ commits محلية. مفيش push ولا نشر، ومفيش اتصال بقاعدة البيانات. و`live` بيشتغل على `localhost` بس، وبيرفض لو الإعدادات فيها قاعدة بيانات على سيرفر تاني.
- أي إصلاح ممكن يوقف شغل موظفين أو تطبيق موبايل أو جهة تانية بيطلع لك سؤال الأول، ومابيتعملش غير بعد ردك، حتى مع `full`. وردودك بتتحفظ للفحوصات الجاية.
- مابتضيفش بوتات أو CI أو hooks (زي Dependabot) غير لو طلبتها أو أكدت عليها.
- الموقع مابيتحميش غير بعد النشر وتنفيذ الإجراءات اليدوية.

## للتطوير
`skills/security-audit/scripts`: `scan.js` (الفحص والملخص)، `methods.js` (مراجعة الـ methods)، `report.js` (التقارير)، `triage.js` (نتايج الأدوات التانية)، `live.js` (التجربة على التطبيق الشغال)، `server-check.ps1` (فحص السيرفر)، `team.js` (توزيع الشغل على الـ agents)، `ci-review.js` (مراجعة الـ pull requests)، `render-dashboard.js` (اللوحة)، `check-changes.js` (التحذير التلقائي)، `controls.js` (المعايير)، `texts.js` (النصوص الجاهزة). الاختبارات: `node --test tests/skill.test.mjs tests/live.test.mjs`.

جزء من أفكار التأكد من الثغرات والتحقق من الإصلاح مستوحى من [Strix](https://github.com/usestrix/strix) (Apache-2.0)، ومكتوب هنا بصياغتنا. وأفكار تانية، زي تحديد مين يقدر يستغل كل ثغرة ومراجعة نتايج الأدوات التانية، جاية من [Claude Security](https://github.com/anthropics/claude-plugins-official/tree/main/plugins/claude-security) بتاع Anthropic. رخصته مغلقة، فمفيش هنا أي نص أو كود منه، والمشروع ده مش تابع لـ Anthropic. وأفكار زي البحث عن نفس السبب في أماكن تانية، والصلاحية اللي بتفضل شغالة بعد ما المفروض تنتهي، وتشغيل git بحذر على مشاريع الغير، مستوحاة من [security-audit-skill](https://github.com/cloudflare/security-audit-skill) بتاعة Cloudflare (MIT)، ومكتوبة هنا بصياغتنا وكودنا.

## الرخصة
[MIT](LICENSE)
