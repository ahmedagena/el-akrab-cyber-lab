package com.elakrab.cyberlab

import okhttp3.OkHttpClient
import okhttp3.Request
import org.jsoup.Jsoup
import java.net.InetAddress
import java.net.URI
import java.util.concurrent.TimeUnit

 data class Finding(val title: String, val severity: String, val location: String, val detail: String, val recommendation: String)
 data class AuditReport(val host: String, val pages: Int, val jsFiles: Int, val findings: List<Finding>, val generatedAt: String) {
    fun toText(): String = buildString {
        appendLine("EL-AKRAB CYBER LAB — SECURITY REVIEW")
        appendLine("Target: $host")
        appendLine("Generated: $generatedAt")
        appendLine("Pages reviewed: $pages | JavaScript files: $jsFiles")
        appendLine("=".repeat(48))
        findings.forEachIndexed { i, f ->
            appendLine("${i + 1}. ${f.title} [${f.severity}]")
            appendLine("Location: ${f.location}")
            appendLine(f.detail)
            appendLine("Recommendation: ${f.recommendation}")
            appendLine()
        }
        appendLine("Scope-limited, non-destructive checks only. Manual validation is required.")
    }
}

class SafeWebsiteAuditor {
    private val client = OkHttpClient.Builder()
        .connectTimeout(8, TimeUnit.SECONDS).readTimeout(10, TimeUnit.SECONDS)
        .callTimeout(15, TimeUnit.SECONDS).followRedirects(false)
        .retryOnConnectionFailure(false).build()
    private val maxPages = 25
    private val maxJs = 20
    private val findings = linkedMapOf<String, Finding>()

    suspend fun scan(input: String, onProgress: (Float, String) -> Unit): AuditReport {
        findings.clear()
        val start = normalize(input)
        val host = start.host ?: error("رابط غير صالح")
        require(start.scheme == "https") { "استخدم رابط HTTPS فقط." }
        require(!isLocalOrPrivate(host)) { "العناوين المحلية أو الخاصة غير مسموح بها في هذا الإصدار." }
        val origin = "https://${host.lowercase()}" + (if (start.port != -1 && start.port != 443) ":${start.port}" else "")
        val queue = ArrayDeque<String>(); queue.add(start.toString())
        val visited = linkedSetOf<String>()
        val jsUrls = linkedSetOf<String>()
        var pageCount = 0
        onProgress(0.05f, "التحقق من اتصال HTTPS")
        val first = get(start.toString()) ?: error("تعذر الاتصال بالموقع أو رفض الخادم الطلب")
        inspectHeaders(first.headers, start.toString())
        if (first.code >= 400) add("الصفحة الرئيسية ترجع HTTP ${first.code}", "Informational", start.toString(), "استجابة HTTP غير ناجحة.", "راجع إعدادات المسار والخادم.")
        onProgress(0.15f, "تحليل إعدادات الاستجابة")

        while (queue.isNotEmpty() && visited.size < maxPages) {
            val url = queue.removeFirst()
            if (!visited.add(url)) continue
            val response = if (url == start.toString()) first else get(url) ?: continue
            pageCount++
            val contentType = response.headers["Content-Type"].orEmpty()
            if (contentType.contains("text/html", true) || url == start.toString()) {
                val html = response.body?.string()?.take(1_000_000).orEmpty()
                val doc = Jsoup.parse(html, url)
                doc.select("script[src]").forEach { el ->
                    resolveInScope(origin, url, el.attr("src"))?.let { if (jsUrls.size < maxJs) jsUrls.add(it) }
                }
                doc.select("a[href]").forEach { el ->
                    resolveInScope(origin, url, el.attr("href"))?.let { link ->
                        if (queue.size + visited.size < maxPages && !link.substringBefore('#').contains("mailto:", true)) queue.add(link.substringBefore('#'))
                    }
                }
            } else response.body?.close()
            onProgress(0.15f + 0.55f * (visited.size.toFloat() / maxPages), "استكشاف الصفحات ${visited.size}/$maxPages")
            kotlinx.coroutines.delay(180)
        }

        var jsDone = 0
        for (js in jsUrls) {
            val res = get(js)
            if (res != null && res.isSuccessful) {
                val body = res.body?.string()?.take(500_000).orEmpty()
                inspectJavaScript(js, body)
            }
            jsDone++
            onProgress(0.72f + 0.20f * jsDone / jsUrls.size.coerceAtLeast(1), "تحليل JavaScript $jsDone/${jsUrls.size}")
            kotlinx.coroutines.delay(150)
        }
        onProgress(0.95f, "إنهاء التقرير")
        return AuditReport(host, pageCount, jsUrls.size, findings.values.toList(), java.time.Instant.now().toString())
    }

    private fun normalize(raw: String): URI {
        val value = raw.trim().let { if (it.startsWith("http://") || it.startsWith("https://")) it else "https://$it" }
        val uri = URI(value).normalize()
        require(uri.userInfo == null && uri.host != null) { "الرابط يحتوي على بيانات أو صيغة غير صالحة." }
        return uri
    }

    private fun isLocalOrPrivate(host: String): Boolean {
        return try {
            val h = host.lowercase()
            if (h == "localhost" || h.endsWith(".local") || h.endsWith(".internal")) true
            else InetAddress.getAllByName(host).any { a ->
                a.isAnyLocalAddress || a.isLoopbackAddress || a.isLinkLocalAddress || a.isSiteLocalAddress || a.isMulticastAddress
            }
        } catch (_: Exception) { true }
    }

    private fun resolveInScope(origin: String, base: String, raw: String): String? {
        return try {
            if (raw.isBlank() || raw.startsWith("#") || raw.startsWith("javascript:", true) || raw.startsWith("data:", true)) null
            else {
                val resolved = URI(base).resolve(raw).normalize()
                if (resolved.scheme != "https" || resolved.host?.equals(URI(origin).host, true) != true || resolved.userInfo != null) null
                else resolved.toString().takeIf { it.length < 2048 }
            }
        } catch (_: Exception) { null }
    }

    private data class SimpleResponse(val code: Int, val headers: Map<String, String>, val body: okhttp3.ResponseBody?) {
        val isSuccessful get() = code in 200..299
    }

    private fun get(url: String): SimpleResponse? = try {
        val request = Request.Builder().url(url).header("User-Agent", "ElAkrabCyberLab/1.0 (authorized non-destructive audit)").get().build()
        client.newCall(request).execute().use { r ->
            val headers = r.headers.names().associateWith { r.header(it).orEmpty() }
            // Body is consumed while response is open; keep only a bounded textual copy.
            val bodyText = r.body?.string()?.take(1_000_000)
            SimpleResponse(r.code, headers, bodyText?.let { okhttp3.ResponseBody.create(null, it) })
        }
    } catch (_: Exception) { null }

    private fun inspectHeaders(headers: Map<String, String>, url: String) {
        val required = listOf(
            "Strict-Transport-Security" to "غياب HSTS",
            "Content-Security-Policy" to "غياب Content-Security-Policy",
            "X-Content-Type-Options" to "غياب X-Content-Type-Options",
            "Referrer-Policy" to "غياب Referrer-Policy"
        )
        required.forEach { (key, title) -> if (headers.keys.none { it.equals(key, true) })
            add(title, "Low", url, "لم يتم رصد ترويسة $key في الاستجابة المفحوصة.", "اضبط الترويسة بعد اختبار توافقها مع التطبيق.") }
        val server = headers.entries.firstOrNull { it.key.equals("Server", true) }?.value
        if (!server.isNullOrBlank()) add("Server header disclosed", "Informational", url, "الخادم يعلن قيمة Server: ${server.take(120)}", "قلل تفاصيل بصمة الخادم إذا لم تكن مطلوبة.")
        val cookies = headers.entries.filter { it.key.equals("Set-Cookie", true) }.map { it.value }
        cookies.forEach { c ->
            if (!c.contains("; Secure", true)) add("Cookie without Secure attribute", "Low", url, "تم رصد Set-Cookie دون Secure.", "أضف Secure للكوكيز التي يجب إرسالها عبر HTTPS فقط.")
            if (!c.contains("HttpOnly", true)) add("Cookie without HttpOnly", "Informational", url, "تم رصد كوكي لا يعلن HttpOnly.", "استخدم HttpOnly للكوكيز التي لا تحتاج JavaScript للوصول إليها.")
            if (!c.contains("SameSite", true)) add("Cookie without SameSite", "Low", url, "تم رصد كوكي دون SameSite ظاهر.", "حدد SameSite مناسبًا مثل Lax أو Strict بعد اختبار تسجيل الدخول.")
        }
        val allowOrigin = headers.entries.firstOrNull { it.key.equals("Access-Control-Allow-Origin", true) }?.value
        if (allowOrigin == "*") add("Wildcard CORS policy", "Informational", url, "الاستجابة تسمح بأصل عام عبر Access-Control-Allow-Origin: *.", "تأكد أن الموارد عامة فعلًا؛ استخدم قائمة أصول محددة للبيانات الحساسة.")
    }

    private fun inspectJavaScript(url: String, js: String) {
        val patterns = listOf(
            Regex("(?i)(api[_-]?key|secret[_-]?key|client[_-]?secret)\\s*[:=]\\s*['\"]([^'\"]{12,})['\"]") to "Possible hard-coded credential",
            Regex("(?i)-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----") to "Private-key marker in JavaScript",
            Regex("(?i)https?://(?:localhost|127\\.0\\.0\\.1)/[^'\\\"\\s]*") to "Local development endpoint reference"
        )
        patterns.forEach { (regex, title) ->
            if (regex.containsMatchIn(js)) add(title, "Review", url, "ظهر نمط يستحق مراجعة يدوية؛ لم يتم استخراج أو عرض قيمة سرية.", "انقل الأسرار إلى الخادم، وألغِ أي مفتاح مكشوف بعد التأكد من طبيعته.")
        }
        val libHints = listOf("jquery" to "jQuery", "react" to "React", "angular" to "Angular", "vue" to "Vue")
        libHints.forEach { (needle, label) -> if (js.contains(needle, true)) add("JavaScript library detected: $label", "Informational", url, "تم العثور على إشارة نصية للمكتبة؛ الإصدار غير مؤكد.", "تحقق من الإصدار عبر مصدر موثوق وجدول التحديثات.") }
    }

    private fun add(title: String, severity: String, location: String, detail: String, recommendation: String) {
        val key = "$title|$location"
        findings.putIfAbsent(key, Finding(title, severity, location, detail, recommendation))
    }
}
