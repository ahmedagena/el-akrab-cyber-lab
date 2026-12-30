package com.elakrab.cyberlab

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private val Ink = Color(0xFF0B1017)
private val Panel = Color(0xFF151D28)
private val Gold = Color(0xFFE2AD43)
private val Muted = Color(0xFF9AA8B8)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { CyberLabScreen() }
    }
}

@Composable
private fun CyberLabScreen() {
    val context = LocalContext.current
    var target by remember { mutableStateOf("") }
    var running by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("جاهز للفحص") }
    var progress by remember { mutableFloatStateOf(0f) }
    var report by remember { mutableStateOf<AuditReport?>(null) }
    var error by remember { mutableStateOf<String?>(null) }

    MaterialTheme(colorScheme = darkColorScheme(
        background = Ink, surface = Panel, primary = Gold,
        onPrimary = Ink, onBackground = Color.White, onSurface = Color.White
    )) {
        Surface(modifier = Modifier.fillMaxSize(), color = Ink) {
            Column(Modifier.fillMaxSize().padding(18.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.Security, contentDescription = null, tint = Gold, modifier = Modifier.size(34.dp))
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text("EL-AKRAB", color = Gold, fontWeight = FontWeight.Black, style = MaterialTheme.typography.titleLarge)
                        Text("CYBER LAB  •  MOBILE AUDITOR", color = Muted, style = MaterialTheme.typography.labelSmall)
                    }
                }
                Spacer(Modifier.height(22.dp))
                Text("Website security audit", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
                Text("فحص دفاعي غير تدميري للنطاق المصرّح لك باختباره", color = Muted)
                Spacer(Modifier.height(18.dp))
                OutlinedTextField(
                    value = target, onValueChange = { target = it }, modifier = Modifier.fillMaxWidth(),
                    label = { Text("رابط الموقع HTTPS") }, placeholder = { Text("https://example.com") },
                    singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    enabled = !running, shape = RoundedCornerShape(14.dp)
                )
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = {
                        error = null; report = null; progress = 0f; running = true; status = "بدء الفحص…"
                        (context as? MainActivity)?.lifecycleScope?.launch {
                            try {
                                report = withContext(Dispatchers.IO) { SafeWebsiteAuditor().scan(target) { p, s -> progress = p; status = s } }
                                status = "اكتمل الفحص"; progress = 1f
                            } catch (t: Throwable) {
                                error = t.message ?: "تعذر إكمال الفحص"; status = "توقف الفحص"
                            } finally { running = false }
                        }
                    }, enabled = !running && target.isNotBlank(), modifier = Modifier.fillMaxWidth().height(52.dp)
                ) { Text(if (running) "جاري الفحص…" else "ابدأ الفحص", fontWeight = FontWeight.Bold) }
                Spacer(Modifier.height(14.dp))
                Card(colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(14.dp)) {
                    Column(Modifier.fillMaxWidth().padding(14.dp)) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(status, fontWeight = FontWeight.SemiBold)
                            Text("${(progress * 100).toInt()}%", color = Gold)
                        }
                        Spacer(Modifier.height(9.dp))
                        LinearProgressIndicator(progress = { progress }, modifier = Modifier.fillMaxWidth(), color = Gold, trackColor = Color(0xFF303B49))
                    }
                }
                error?.let { Text(it, color = Color(0xFFFF7777), modifier = Modifier.padding(top = 10.dp)) }
                report?.let { r ->
                    Spacer(Modifier.height(16.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("نتائج الفحص", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                        TextButton(onClick = {
                            val send = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"; putExtra(Intent.EXTRA_SUBJECT, "EL-AKRAB Security Audit")
                                putExtra(Intent.EXTRA_TEXT, r.toText())
                            }
                            context.startActivity(Intent.createChooser(send, "تصدير التقرير"))
                        }) { Text("تصدير التقرير") }
                    }
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        item { SummaryCard(r) }
                        items(r.findings) { finding -> FindingCard(finding) }
                    }
                }
                if (report == null && error == null) {
                    Spacer(Modifier.height(18.dp))
                    Text("الفحوصات المتاحة", color = Gold, fontWeight = FontWeight.Bold)
                    Text("HTTPS/TLS • Security Headers • Cookies • CORS • robots.txt • Sitemap • روابط الصفحات • ملفات JavaScript ومؤشرات التسريب", color = Muted, modifier = Modifier.padding(top = 7.dp))
                }
            }
        }
    }
}

@Composable
private fun SummaryCard(report: AuditReport) {
    Card(colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(14.dp)) {
        Column(Modifier.padding(14.dp)) {
            Text(report.host, color = Gold, fontWeight = FontWeight.Bold)
            Text("${report.pages} صفحات • ${report.jsFiles} ملفات JavaScript • ${report.findings.size} ملاحظات", color = Muted)
            Text("تنبيه: النتائج مؤشرات تدقيق وليست إثباتًا تلقائيًا لاستغلال ثغرة.", color = Muted, style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
private fun FindingCard(f: Finding) {
    Card(colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(12.dp)) {
        Column(Modifier.padding(13.dp)) {
            Text(f.title, fontWeight = FontWeight.Bold)
            Text("${f.severity}  •  ${f.location}", color = Gold, style = MaterialTheme.typography.labelMedium)
            Text(f.detail, color = Muted, style = MaterialTheme.typography.bodySmall)
            Text("التوصية: ${f.recommendation}", style = MaterialTheme.typography.bodySmall)
        }
    }
}
