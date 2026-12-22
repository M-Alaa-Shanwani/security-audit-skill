// Ready-made impact/fix wording for findings the scanner decides itself, and the actions only people can do.
// find: id -> { t: fix type, b: default batch, ar:[impact, fix], en:[impact, fix] }
exports.find = {
'CF-01':{t:'BOTH',b:1,ar:['أي حد معاه نسخة من الـ repo يقدر يستخدم الأسرار دي','انقل القيم لمتغيرات بيئة، وبعدها غيّر كل سر اتكشف (المسح لوحده مايكفيش)'],en:['Anyone with a copy of the repo can use these secrets','Move values to environment variables, then rotate every exposed secret (deleting is not enough)']},
'CF-09':{t:'BOTH',b:1,ar:['الملف بيتحمّل من المتصفح من غير تسجيل دخول','انقله بره الفولدر العام وألغي المفتاح القديم'],en:['The file can be downloaded by anyone','Move it out of the public folder and revoke the old key']},
'OP-02':{t:'MANUAL',b:0,ar:['قاعدة البيانات ممكن توصلها محاولات دخول من أي مكان في الإنترنت','اقفل البورت في الـ firewall على سيرفر التطبيق بس وغيّر الباسورد'],en:['The database accepts connections from the whole internet','Restrict the port to the application server and rotate the login']},
'XS-04':{t:'BOTH',b:1,ar:['أي زائر يقدر ياخد المفتاح من ملفات الموقع ويستخدمه على حسابكم','المفاتيح المدفوعة تعدّي من الـ backend؛ مفتاح الخرائط يتقيّد بالدومين'],en:['Any visitor can take the key and use it on your bill','Proxy paid APIs through the backend; restrict browser map keys by referrer']},
'AU-12':{t:'BOTH',b:2,ar:['الباسورد الافتراضي معروف للكل، وده باب دخول كامل','باسورد عشوائي أو من الإعدادات وقت الإنشاء، وتغيير الحسابات الحالية'],en:['The default password is public knowledge: full takeover','Random or configured seed password; change existing accounts']},
'CF-07':{t:'BOTH',b:2,ar:['نفس مشكلة AU-12','راجع AU-12'],en:['Same as AU-12','See AU-12']},
'AU-05':{t:'CODE',b:2,ar:['ممكن يتقبل توكن مزوّر أو قديم','فعّل كل خطوات التحقق واستخدم شهادة إنتاج'],en:['Forged or stale tokens may be accepted','Turn on every validation flag and use a production certificate']},
'AU-06':{t:'BOTH',b:5,ar:['أي ثغرة XSS تقدر تسرق جلسة المستخدم','قوّي الـ CSP وامنع السكربتات الخارجية، أو انقل التوكن لـ HttpOnly cookie'],en:['Any XSS can steal the session','Strict CSP and no foreign scripts, or HttpOnly cookies']},
'AU-11':{t:'CODE',b:2,ar:['التوكن المسروق يفضل شغال مدة طويلة','قلل المدة لساعة مع refresh token'],en:['A stolen token stays valid too long','Reduce to one hour with refresh tokens']},
'AC-06':{t:'CODE',b:5,ar:['مواقع مش بتاعتكم تقدر تكلم الـ API بجلسة المستخدم','قائمة دومينات محددة في الإنتاج'],en:['Foreign origins can call the API with the user session','Explicit production origin list']},
'CF-11':{t:'CODE',b:5,ar:['إعدادات تطوير شغالة في الإنتاج','شيل localhost من إعدادات الإنتاج'],en:['Development settings active in production','Remove localhost from production config']},
'CR-01':{t:'BOTH',b:5,ar:['أول زيارة ممكن تتحول لـ HTTP','فعّل HSTS'],en:['The first visit can be downgraded to HTTP','Enable HSTS']},
'CF-03':{t:'CODE',b:5,ar:['رسائل الأخطاء بتكشف تفاصيل داخلية','رسالة عامة للمستخدم والتفاصيل في الـ log بس'],en:['Error messages reveal internals','Generic message to users, details in logs only']},
'LG-02':{t:'CODE',b:1,ar:['اللي يوصل للـ logs ياخد توكنات شغالة','اقفل ShowPII في الإنتاج'],en:['Anyone reading logs gets working tokens','Disable ShowPII in production']},
'CF-04':{t:'CODE',b:5,ar:['تفاصيل الكود ظاهرة للزوار','اقفل source maps والـ debug في الإنتاج'],en:['Source or debug details visible to visitors','Disable source maps/debug in production']},
'XS-05':{t:'CODE',b:5,ar:['لو المصدر الخارجي اتخترق، كوده يشتغل عندكم','integrity أو استضافة محلية للسكربت'],en:['A compromised third party runs code on your site','Add integrity or self-host']},
'LG-05':{t:'CODE',b:6,ar:['الأخطاء بتختفي من غير ما حد يعرف','سجّل الخطأ وارفض العملية'],en:['Failures disappear silently','Log and deny']},
'LG-03':{t:'CODE',b:6,ar:['ممكن تزوير سطور في الـ log','استخدم message templates'],en:['Log lines can be forged','Use message templates']},
'SC-01':{t:'CODE',b:6,ar:['ثغرات معروفة وليها أدوات استغلال جاهزة','حدّث الإصدارات المذكورة واعمل build واختبارات'],en:['Publicly known vulnerabilities with ready exploits','Upgrade the listed versions, build and test']},
'SC-02':{t:'CODE',b:6,ar:['إصدارات مختلفة بين الأجهزة والسيرفر','ملف قفل واحد بس لكل تطبيق'],en:['Different versions between machines and server','Keep one lock file per app']},
'SC-03':{t:'MANUAL',b:0,ar:['مفيش تحديثات أمان جديدة للإصدار ده','خطط لترقية لإصدار مدعوم كشغلانة لوحدها'],en:['No more security patches for this version','Plan an upgrade as its own project']},
'SC-04':{t:'CODE',b:6,ar:['خطوات الـ CI ممكن تتغير من بره','ثبّت الإصدارات بـ SHA'],en:['CI steps can change under you','Pin actions by SHA']},
'SC-05':{t:'CODE',b:6,ar:['الثغرات الجديدة مش هتتكشف لوحدها','ضيف dependabot.yml وفعّل secret scanning'],en:['New vulnerabilities go unnoticed','Add dependabot.yml and enable secret scanning']},
'CF-08':{t:'CODE',b:6,ar:['لو الـ container اتخترق، المهاجم root جواه','ضيف USER غير root'],en:['A compromised container gives root inside it','Add a non-root USER']},
'IN-01':{t:'CODE',b:3,ar:['قراية أو تعديل قاعدة البيانات كلها','استخدم parameters'],en:['Full read/write of the database','Use parameters']},
'IN-06':{t:'CODE',b:3,ar:['تشغيل كود على السيرفر','استخدم System.Text.Json من غير أنواع'],en:['Remote code execution','Use System.Text.Json without type names']},
'IN-07':{t:'CODE',b:3,ar:['قراية ملفات من السيرفر','اقفل DTD'],en:['Server file disclosure','Disable DTD']},
'CR-03':{t:'CODE',b:2,ar:['الأكواد ممكن تتخمّن','RandomNumberGenerator'],en:['Codes can be predicted','Use RandomNumberGenerator']},
'CR-04':{t:'CODE',b:1,ar:['حد في النص يقدر يقرا الاتصال','شيل تجاوز فحص الشهادة'],en:['Traffic can be intercepted','Remove the certificate bypass']},
};
// act: id -> { p: priority, o: owner, when: statuses, ar:[action, where, done], en:[...] }
exports.act = {
'OP-02':{p:'today',o:'IT + DBA',when:['FAIL'],ar:['قفل بورت قاعدة البيانات على سيرفر التطبيق أو الـ VPN بس، وتغيير باسورد الـ login','Firewall + SQL Server','البورت مايردش من بره والباسورد القديم مرفوض'],en:['Restrict the DB port to the app server/VPN and rotate the login','Firewall + SQL Server','Port closed from outside; old password rejected']},
'CF-01':{p:'today',o:'Dev + DBA',when:['FAIL','PARTIAL'],ar:['تغيير كل سر ظهر في الكود أو في تاريخ git (قاعدة البيانات، مفاتيح الـ APIs، كلمات سر الشهادات)','لوحة كل خدمة + متغيرات البيئة على السيرفر','القيم القديمة ملغية'],en:['Rotate every secret found in code or git history','Each provider console + server environment variables','Old values revoked']},
'CF-09':{p:'today',o:'Dev',when:['FAIL'],ar:['إلغاء المفتاح المكشوف ومسح الملف من السيرفر الشغال','Cloud Console + السيرفر','الرابط يرجع 404'],en:['Revoke the exposed key and delete the file from the live server','Cloud console + server','URL returns 404']},
'AU-12':{p:'today',o:'DBA + Dev',when:['FAIL','PASS','PARTIAL'],ar:['التأكد إن حسابات الأدمن الحالية مش بالباسورد الافتراضي','جدول AbpUsers: آخر تاريخ تغيير باسورد لـ admin','كل أدمن بباسورد جديد'],en:['Confirm live admin accounts do not use the default password','AbpUsers: last password change of admin','Every admin has a new password']},
'XS-04':{p:'week',o:'Dev',when:['PARTIAL'],ar:['تقييد مفتاح خرائط Google بالدومين والـ APIs المستخدمة','Google Cloud Console → Credentials','المفتاح مايشتغلش من دومين تاني'],en:['Restrict the Google browser key by referrer and API','Google Cloud Console → Credentials','Key fails from another domain']},
'SC-03':{p:'planned',o:'Dev + Management',when:['FAIL'],ar:['خطة ترقية للإصدارات اللي خلص دعمها','خطة عمل منفصلة','الإصدارات الجديدة على الإنتاج'],en:['Plan the upgrade of unsupported versions','Separate project','Supported versions in production']},
'LG-09':{p:'week',o:'IT + Dev',when:['MANUAL','FAIL'],ar:['تحديد هل فيه Cloudflare أو proxy قدام السيرفر، وضبط KnownProxies/KnownNetworks قبل الاعتماد على الـ rate limit','ForwardedHeadersOptions','الـ log بيسجل IP الزائر الحقيقي'],en:['Tell whether a proxy/CDN is in front and set KnownProxies/KnownNetworks before relying on rate limits','ForwardedHeadersOptions','Logs show the real visitor IP']},
};
const M=(p,o,ar,en)=>({p,o,when:['MANUAL'],ar,en});
Object.assign(exports.act,{
'OP-01':M('week','IT',['تفعيل WAF وحدود طلبات قدام كل موقع عام','Cloudflare أو ما يماثله','القواعد شغالة'],['Enable a WAF and rate rules on every public host','Cloudflare or equivalent','Rules active']),
'OP-03':M('week','IT',['التأكد من نسخ احتياطية مشفرة بره السيرفر وتجربة استرجاعها','السيرفر','استرجاع ناجح متجرّب'],['Confirm encrypted off-server backups and test a restore','Server','Restore tested']),
'OP-05':M('week','IT',['تقييد RDP وSQL ولوحة الاستضافة بـ VPN أو IPs محددة','Firewall','مفيش وصول من بره'],['Limit RDP, SQL and the hosting panel to VPN/allowlisted IPs','Firewall','No outside access']),
'OP-04':M('planned','IT',['مراجعة تحديثات Windows وIIS وSQL Server','السيرفر','كلها محدثة'],['Check Windows, IIS and SQL Server updates','Server','All current']),
'OP-06':M('planned','Dev + IT',['كتابة خطة تغيير الأسرار وإنهاء الجلسات بسرعة وقت الطوارئ','مستند داخلي','الخطة مكتوبة'],['Write a quick secret-rotation and session-revocation plan','Internal document','Plan written']),
'OP-07':M('planned','IT',['لو فيه CDN: السيرفر يقبل من عناوينه بس','Firewall','الطلب المباشر مرفوض'],['If a CDN is used, accept only its ranges','Firewall','Direct requests refused']),
'OP-08':M('planned','IT',['تفعيل MFA على لوحة الاستضافة','Plesk / cPanel','MFA شغال'],['Turn on MFA for the hosting panel','Plesk / cPanel','MFA active']),
'FU-06':M('week','IT',['منع تشغيل السكريبتات جوه فولدرات الرفع','IIS → Handler Mappings (Read)','ملف aspx جوه الفولدر مايشتغلش'],['Block script execution in upload folders','IIS → Handler Mappings (Read)','An .aspx there does not run']),
'FU-04':M('planned','IT + Management',['قرار: هل ملفات الزوار محتاجة فحص فيروسات','السيرفر','القرار متاخد'],['Decide on antivirus scanning of visitor uploads','Server','Decision made']),
'LG-04':M('planned','IT',['تنبيه عند زيادة الدخول الفاشل أو أخطاء 500','نظام المراقبة','التنبيه متجرّب'],['Alert on failed-login and 500 spikes','Monitoring','Alert tested']),
'LG-10':M('planned','IT',['تنبيه على أدوات الهجوم والأدمن الجديد','WAF / logs','التنبيه متجرّب'],['Alert on attack tools and new admins','WAF / logs','Alert tested']),
'CF-10':M('planned','IT',['تحديد المشاريع اللي على نفس سيرفر قاعدة البيانات أو نفس الـ login','SQL Server','login منفصل لكل مشروع'],['List projects sharing the DB server or login','SQL Server','One login per project']),
});
exports.act['XS-04'].fail = { p: 'today', o: 'Dev', ar: ['إلغاء المفتاح المدفوع اللي ظاهر في كود الواجهة ومراجعة استهلاكه', 'لوحة الخدمة (OpenAI أو غيرها)', 'المفتاح القديم ملغي'], en: ['Revoke the paid key exposed in frontend code and review its usage', 'Provider console (OpenAI or other)', 'Old key revoked'] };
