package org.freedomapps.cloudvault

import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.Settings
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import java.io.File

private val Gold = Color(0xFFD9BE7C)
private val Bg = Color(0xFF0F1116)
private val Panel = Color(0xFF1B1F29)
private val Muted = Color(0xFF9A9A9F)

private val scheme = darkColorScheme(
    primary = Gold, onPrimary = Color(0xFF1A1A1A), background = Bg, surface = Panel,
    onBackground = Color(0xFFE6E3DA), onSurface = Color(0xFFE6E3DA), surfaceVariant = Panel,
    secondaryContainer = Color(0xFF3A3424), onSecondaryContainer = Gold,
)

data class VFile(val token: String, val count: Long?, val bytes: Long?)
data class Dossier(val id: String, val name: String, val category: String?, val note: String,
                   val labels: List<String>, val thumb: Boolean, val files: List<VFile>)

private fun parseDossiers(json: String): List<Dossier> {
    if (json.isBlank()) return emptyList()
    val a = JSONArray(json)
    return (0 until a.length()).map { i ->
        val o = a.getJSONObject(i)
        val f = o.getJSONArray("files")
        val labels = o.optJSONArray("labels")
        Dossier(
            o.getString("id"), o.getString("name"),
            if (o.isNull("category")) null else o.getString("category"),
            o.optString("note", ""),
            if (labels == null) emptyList() else (0 until labels.length()).map { labels.getString(it) },
            o.optBoolean("thumb", false),
            (0 until f.length()).map { j ->
                val x = f.getJSONObject(j)
                VFile(x.getString("token"), if (x.isNull("count")) null else x.getLong("count"),
                      if (x.isNull("bytes")) null else x.getLong("bytes"))
            })
    }.sortedWith(compareBy({ it.category ?: "" }, { it.name.lowercase() }))
}

private fun human(b: Long?): String {
    if (b == null) return ""
    val u = listOf("B", "KB", "MB", "GB", "TB")
    var v = b.toDouble(); var i = 0
    while (v >= 1024 && i < u.size - 1) { v /= 1024; i++ }
    return if (i == 0) "$b B" else String.format("%.1f %s", v, u[i])
}

private fun ext(p: String) = p.substringAfterLast('.', "").lowercase()
private fun isImage(p: String) = ext(p) in setOf("jpg", "jpeg", "png", "gif", "bmp", "webp")
private fun isText(p: String) = ext(p) in setOf("txt", "md", "csv", "json", "xml", "log", "ini", "html", "htm", "yaml", "yml")

private fun hasFileAccess(): Boolean =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) Environment.isExternalStorageManager() else true

private fun wipeOpened(ctx: Context) {
    File(ctx.cacheDir, "open").listFiles()?.forEach { f ->
        runCatching { f.writeBytes(ByteArray(f.length().toInt().coerceAtMost(64 shl 20))) }
        f.delete()
    }
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // No screenshots, and a blank preview in the recent-apps list.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        wipeOpened(this)
        setContent { MaterialTheme(colorScheme = scheme) { Surface(Modifier.fillMaxSize(), color = Bg) { App() } } }
    }

    override fun onDestroy() {
        if (isFinishing) { Native.lock(); wipeOpened(this) }
        super.onDestroy()
    }
}

private sealed class Screen {
    object Disclaimer : Screen()
    object Permission : Screen()
    object Unlock : Screen()
    object List : Screen()
    data class Detail(val d: Dossier) : Screen()
}

@Composable
private fun App() {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val prefs = remember { ctx.getSharedPreferences("cloudvault", Context.MODE_PRIVATE) }
    var screen by remember {
        mutableStateOf<Screen>(
            when {
                !prefs.getBoolean("accepted", false) -> Screen.Disclaimer
                !hasFileAccess() -> Screen.Permission
                else -> Screen.Unlock
            })
    }
    var dossiers by remember { mutableStateOf(listOf<Dossier>()) }
    val lock = {
        Native.lock(); wipeOpened(ctx); dossiers = emptyList(); screen = Screen.Unlock
    }
    when (val s = screen) {
        Screen.Disclaimer -> Disclaimer {
            prefs.edit().putBoolean("accepted", true).apply()
            screen = if (hasFileAccess()) Screen.Unlock else Screen.Permission
        }
        Screen.Permission -> Permission { if (hasFileAccess()) screen = Screen.Unlock }
        Screen.Unlock -> Unlock(prefs) { list -> dossiers = list; screen = Screen.List }
        Screen.List -> {
            BackHandler { lock() }
            DossierList(dossiers, onOpen = { screen = Screen.Detail(it) }, onLock = lock,
                        onReload = { dossiers = parseDossiers(Native.dossiers()) })
        }
        is Screen.Detail -> {
            BackHandler { screen = Screen.List }
            Detail(s.d, onBack = { screen = Screen.List })
        }
    }
}

@Composable
private fun Title(sub: String? = null) {
    Column(Modifier.fillMaxWidth().padding(top = 28.dp, bottom = 16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Text("CLOUD VAULT", color = Gold, fontSize = 28.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
        if (sub != null) Text(sub, color = Muted, fontSize = 13.sp)
    }
}

@Composable
private fun Disclaimer(onAccept: () -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp)) {
        Title("Android preview")
        Card(colors = CardDefaults.cardColors(containerColor = Panel)) {
            Column(Modifier.padding(16.dp)) {
                Text("Under development", color = Gold, fontWeight = FontWeight.Bold, fontSize = 18.sp)
                Spacer(Modifier.height(8.dp))
                Text("This Android app is an early preview. It uses the same encryption core as the desktop program " +
                     "and reads the same vault files, but it has had much less testing on phones.")
                Spacer(Modifier.height(8.dp))
                Text("• Keep a backup of your original files and of your vault folder.\n" +
                     "• If you forget your passwords, nobody can open your files.\n" +
                     "• The app has no internet access and sends nothing anywhere.\n" +
                     "• Free software, provided without any warranty (GPL-3.0).")
            }
        }
        Spacer(Modifier.height(20.dp))
        Button(onClick = onAccept, modifier = Modifier.fillMaxWidth()) { Text("I understand") }
    }
}

@Composable
private fun Permission(onCheck: () -> Unit) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val owner = androidx.lifecycle.compose.LocalLifecycleOwner.current
    DisposableEffect(owner) {
        val obs = androidx.lifecycle.LifecycleEventObserver { _, e -> if (e == androidx.lifecycle.Lifecycle.Event.ON_RESUME) onCheck() }
        owner.lifecycle.addObserver(obs)
        onDispose { owner.lifecycle.removeObserver(obs) }
    }
    Column(Modifier.fillMaxSize().padding(20.dp)) {
        Title()
        Text("Cloud Vault needs access to your files to read and write vault folders (for example in Download, " +
             "on an SD card, or in a cloud app's folder). It has no internet access.")
        Spacer(Modifier.height(16.dp))
        Button(onClick = {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val i = Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:" + ctx.packageName))
                runCatching { ctx.startActivity(i) }.onFailure { ctx.startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)) }
            }
        }, modifier = Modifier.fillMaxWidth()) { Text("Allow file access") }
    }
}

@Composable
private fun PwField(label: String, value: String, show: Boolean, onChange: (String) -> Unit) {
    OutlinedTextField(value, onChange, label = { Text(label) }, singleLine = true, modifier = Modifier.fillMaxWidth(),
        visualTransformation = if (show) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrect = false))
}

@Composable
private fun Unlock(prefs: android.content.SharedPreferences, onOpened: (List<Dossier>) -> Unit) {
    val scope = rememberCoroutineScope()
    var dir by remember { mutableStateOf(prefs.getString("dir", "/storage/emulated/0/Vault") ?: "") }
    var p1 by remember { mutableStateOf("") }
    var p2 by remember { mutableStateOf("") }
    var p3 by remember { mutableStateOf("") }
    var show by remember { mutableStateOf(false) }
    var create by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var picking by remember { mutableStateOf(false) }
    if (picking) FolderPicker(dir, onPick = { dir = it; picking = false }, onCancel = { picking = false })
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp).imePadding()) {
        Title("Encrypted vault for your files")
        OutlinedTextField(dir, { dir = it }, label = { Text("Vault folder") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            trailingIcon = { IconButton(onClick = { picking = true }) { Icon(Icons.Default.FolderOpen, "Choose folder") } })
        Spacer(Modifier.height(8.dp))
        PwField("Password 1", p1, show) { p1 = it }
        PwField("Password 2", p2, show) { p2 = it }
        PwField("Password 3 (index)", p3, show) { p3 = it }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(show, { show = it }); Text("show passwords")
            Spacer(Modifier.width(12.dp))
            Checkbox(create, { create = it }); Text("new vault")
        }
        if (create) Text("A new vault: choose three different, long passwords and write them down. Without them nobody can open your files.",
                         color = Muted, fontSize = 13.sp)
        error?.let { Text(it, color = Color(0xFFE57373), modifier = Modifier.padding(vertical = 8.dp)) }
        Spacer(Modifier.height(12.dp))
        Button(enabled = !busy && p1.isNotEmpty() && p2.isNotEmpty(), modifier = Modifier.fillMaxWidth(), onClick = {
            busy = true; error = null
            val (a, b, c) = Triple(p1.toByteArray(), p2.toByteArray(), p3.toByteArray())
            scope.launch {
                val r = withContext(Dispatchers.IO) {
                    val ok = Native.open(dir, a, b, c, create)
                    a.fill(0); b.fill(0); c.fill(0)
                    if (ok) Result.success(parseDossiers(Native.dossiers())) else Result.failure(Exception(Native.lastError()))
                }
                busy = false
                r.onSuccess { list ->
                    prefs.edit().putString("dir", dir).apply()
                    p1 = ""; p2 = ""; p3 = ""
                    onOpened(list)
                }.onFailure { error = it.message }
            }
        }) { Text(if (busy) "Opening… (this takes a few seconds)" else if (create) "Create vault" else "Open vault") }
        if (busy) LinearProgressIndicator(Modifier.fillMaxWidth().padding(top = 8.dp))
        Spacer(Modifier.height(20.dp))
        Text("Under development · Cloud Vault ${Native.version()}", color = Muted, fontSize = 12.sp,
             modifier = Modifier.align(Alignment.CenterHorizontally))
    }
}

@Composable
private fun FolderPicker(start: String, onPick: (String) -> Unit, onCancel: () -> Unit) {
    var cur by remember { mutableStateOf(File(start).let { if (it.isDirectory) it else File("/storage/emulated/0") }) }
    val subs = remember(cur) { cur.listFiles()?.filter { it.isDirectory && !it.name.startsWith(".") }?.sortedBy { it.name.lowercase() } ?: emptyList() }
    AlertDialog(onDismissRequest = onCancel,
        title = { Text(cur.path, fontSize = 14.sp) },
        text = {
            LazyColumn(Modifier.heightIn(max = 420.dp)) {
                if (cur.parentFile != null && cur.path != "/storage/emulated/0") item {
                    Text("⬆  ..", Modifier.fillMaxWidth().clickable { cur = cur.parentFile!! }.padding(10.dp))
                }
                items(subs) { f -> Text("📁  ${f.name}", Modifier.fillMaxWidth().clickable { cur = f }.padding(10.dp)) }
            }
        },
        confirmButton = { TextButton(onClick = { onPick(cur.path) }) { Text("Use this folder") } },
        dismissButton = {
            Row {
                TextButton(onClick = { val n = File(cur, "Vault"); n.mkdirs(); cur = n }) { Text("New 'Vault'") }
                TextButton(onClick = onCancel) { Text("Cancel") }
            }
        })
}

@Composable
private fun Thumb(d: Dossier, size: Int) {
    var bmp by remember(d.id) { mutableStateOf<Bitmap?>(null) }
    LaunchedEffect(d.id) {
        if (d.thumb) bmp = withContext(Dispatchers.IO) { Native.thumbnail(d.id)?.let { BitmapFactory.decodeByteArray(it, 0, it.size) } }
    }
    Box(Modifier.size(size.dp).clip(RoundedCornerShape(10.dp)).background(Color(0xFF2A2F3B)), contentAlignment = Alignment.Center) {
        val b = bmp
        if (b != null) Image(b.asImageBitmap(), null, contentScale = ContentScale.Crop, modifier = Modifier.fillMaxSize())
        else Icon(Icons.Default.Person, null, tint = Muted)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DossierList(all: List<Dossier>, onOpen: (Dossier) -> Unit, onLock: () -> Unit, onReload: () -> Unit) {
    val scope = rememberCoroutineScope()
    var q by remember { mutableStateOf("") }
    var cat by remember { mutableStateOf<String?>(null) }
    var adding by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf<String?>(null) }
    var message by remember { mutableStateOf<String?>(null) }
    val cats = remember(all) { all.mapNotNull { it.category }.distinct().sorted() }
    val shown = all.filter { d ->
        (cat == null || d.category == cat) &&
            (q.isBlank() || d.name.contains(q, true) || d.note.contains(q, true) || d.labels.any { it.contains(q, true) })
    }
    if (adding) AddFolder(onCancel = { adding = false }) { src, mode ->
        adding = false; busy = "Encrypting…"
        scope.launch {
            val r = withContext(Dispatchers.IO) { Native.encrypt(src, mode).ifBlank { "Failed: " + Native.lastError() } }
            onReload(); busy = null; message = r
        }
    }
    message?.let { m -> AlertDialog(onDismissRequest = { message = null }, confirmButton = { TextButton({ message = null }) { Text("OK") } },
                                    text = { Text(m) }) }
    Scaffold(containerColor = Bg, topBar = {
        TopAppBar(title = { Text("Cloud Vault", color = Gold, fontFamily = FontFamily.Monospace) },
            colors = TopAppBarDefaults.topAppBarColors(containerColor = Bg),
            actions = {
                IconButton(onClick = { adding = true }) { Icon(Icons.Default.Add, "Encrypt a folder") }
                IconButton(onClick = onLock) { Icon(Icons.Default.Lock, "Lock") }
            })
    }) { pad ->
        Column(Modifier.padding(pad).padding(horizontal = 12.dp)) {
            OutlinedTextField(q, { q = it }, placeholder = { Text("Search name, label or note") }, singleLine = true,
                leadingIcon = { Icon(Icons.Default.Search, null) }, modifier = Modifier.fillMaxWidth())
            if (cats.isNotEmpty()) Row(Modifier.horizontalScroll(rememberScrollState()).padding(vertical = 6.dp)) {
                FilterChip(cat == null, { cat = null }, { Text("All ${all.size}") }); Spacer(Modifier.width(6.dp))
                cats.forEach { c -> FilterChip(cat == c, { cat = if (cat == c) null else c }, { Text(c) }); Spacer(Modifier.width(6.dp)) }
            }
            busy?.let { Text(it, color = Gold); LinearProgressIndicator(Modifier.fillMaxWidth()) }
            if (all.isEmpty() && busy == null) Text("This vault is empty. Tap + to encrypt a folder.", color = Muted, modifier = Modifier.padding(16.dp))
            LazyColumn(Modifier.fillMaxSize()) {
                items(shown, key = { it.id }) { d ->
                    Row(Modifier.fillMaxWidth().clickable { onOpen(d) }.padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Thumb(d, 52)
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            Text(d.name, fontWeight = FontWeight.SemiBold)
                            Text(listOfNotNull(d.category, "${d.files.size} vault file(s)").joinToString(" · "), color = Muted, fontSize = 13.sp)
                        }
                    }
                    HorizontalDivider(color = Color(0xFF262B36))
                }
            }
        }
    }
}

@Composable
private fun AddFolder(onCancel: () -> Unit, onGo: (String, Int) -> Unit) {
    var src by remember { mutableStateOf("/storage/emulated/0/DCIM") }
    var mode by remember { mutableStateOf(1) }
    var picking by remember { mutableStateOf(false) }
    if (picking) FolderPicker(src, onPick = { src = it; picking = false }, onCancel = { picking = false })
    AlertDialog(onDismissRequest = onCancel, title = { Text("Encrypt a folder") }, text = {
        Column {
            OutlinedTextField(src, { src = it }, label = { Text("Folder") }, singleLine = true,
                trailingIcon = { IconButton(onClick = { picking = true }) { Icon(Icons.Default.FolderOpen, "Choose") } })
            listOf(1 to "The folder is one dossier", 2 to "Each subfolder is a dossier", 3 to "Subfolders are categories (e.g. years)").forEach { (m, t) ->
                Row(Modifier.fillMaxWidth().clickable { mode = m }, verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(mode == m, { mode = m }); Text(t, fontSize = 14.sp)
                }
            }
            Text("Your originals are not changed or deleted.", color = Muted, fontSize = 12.sp)
        }
    }, confirmButton = { TextButton({ onGo(src, mode) }) { Text("Encrypt") } }, dismissButton = { TextButton(onCancel) { Text("Cancel") } })
}

private sealed class View {
    data class Img(val title: String, val bmp: Bitmap) : View()
    data class Txt(val title: String, val text: String) : View()
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun Detail(d: Dossier, onBack: () -> Unit) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    var contents by remember(d.id) { mutableStateOf<Map<String, List<Pair<String, Long>>>>(emptyMap()) }
    var view by remember { mutableStateOf<View?>(null) }
    var busy by remember { mutableStateOf<String?>(null) }
    var message by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(d.id) {
        contents = withContext(Dispatchers.IO) {
            d.files.associate { f ->
                val a = runCatching { JSONArray(Native.contents(f.token)) }.getOrNull()
                f.token to (if (a == null) emptyList() else (0 until a.length()).map { i -> a.getJSONArray(i).let { it.getString(0) to it.getLong(1) } })
            }
        }
    }
    fun open(token: String, path: String) {
        busy = "Opening $path…"
        scope.launch {
            val r: Any? = withContext(Dispatchers.IO) {
                when {
                    isImage(path) -> Native.extract(token, path, 64L shl 20)?.let { b ->
                        val bmp = BitmapFactory.decodeByteArray(b, 0, b.size); b.fill(0); bmp?.let { View.Img(path, it) } }
                    isText(path) -> Native.extract(token, path, 4L shl 20)?.let { b ->
                        val t = String(b); b.fill(0); View.Txt(path, t) }
                    else -> {
                        val dir = File(ctx.cacheDir, "open").apply { mkdirs() }
                        val f = File(dir, path.substringAfterLast('/'))
                        if (Native.extractTo(token, path, f.path)) f else null
                    }
                }
            }
            busy = null
            when (r) {
                is View -> view = r
                is File -> {
                    val uri = FileProvider.getUriForFile(ctx, "org.freedomapps.cloudvault.files", r)
                    val i = Intent(Intent.ACTION_VIEW).setDataAndType(uri, ctx.contentResolver.getType(uri) ?: "*/*")
                        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    runCatching { ctx.startActivity(Intent.createChooser(i, "Open with")) }
                        .onFailure { message = "No app can open this file." }
                }
                else -> message = "Could not open: " + Native.lastError()
            }
        }
    }
    view?.let { v ->
        Dialog(onClose = { view = null }, title = when (v) { is View.Img -> v.title; is View.Txt -> v.title }) {
            when (v) {
                is View.Img -> Image(v.bmp.asImageBitmap(), null, contentScale = ContentScale.Fit, modifier = Modifier.fillMaxWidth())
                is View.Txt -> Text(v.text, fontFamily = FontFamily.Monospace, fontSize = 13.sp)
            }
        }
    }
    message?.let { m -> AlertDialog(onDismissRequest = { message = null }, confirmButton = { TextButton({ message = null }) { Text("OK") } },
                                    text = { Text(m) }) }
    Scaffold(containerColor = Bg, topBar = {
        TopAppBar(title = { Text(d.name) }, colors = TopAppBarDefaults.topAppBarColors(containerColor = Bg),
            navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } })
    }) { pad ->
        LazyColumn(Modifier.padding(pad).padding(horizontal = 14.dp)) {
            item {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Thumb(d, 84); Spacer(Modifier.width(14.dp))
                    Column {
                        d.category?.let { Text(it, color = Gold) }
                        if (d.labels.isNotEmpty()) Text(d.labels.joinToString(", "), color = Muted, fontSize = 13.sp)
                    }
                }
                if (d.note.isNotBlank()) Text(d.note, modifier = Modifier.padding(top = 10.dp))
                Spacer(Modifier.height(12.dp))
                Button(enabled = busy == null, modifier = Modifier.fillMaxWidth(), onClick = {
                    busy = "Restoring…"
                    scope.launch {
                        val dest = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "Cloud Vault restored").path
                        val toks = JSONArray(d.files.map { it.token }).toString()
                        val r = withContext(Dispatchers.IO) { Native.restore(toks, dest).ifBlank { "Failed: " + Native.lastError() } }
                        busy = null; message = r
                    }
                }) { Icon(Icons.Default.Download, null); Spacer(Modifier.width(8.dp)); Text("Restore to Download") }
                busy?.let { Text(it, color = Gold); LinearProgressIndicator(Modifier.fillMaxWidth()) }
                Text("Tap a picture or text file to view it here, from memory only. Other files open in their app.",
                     color = Muted, fontSize = 12.sp, modifier = Modifier.padding(vertical = 8.dp))
            }
            d.files.forEach { f ->
                item {
                    Text(f.token.take(8) + "….vault · " + human(f.bytes), color = Muted, fontSize = 12.sp, fontFamily = FontFamily.Monospace,
                         modifier = Modifier.padding(top = 10.dp, bottom = 4.dp))
                }
                items(contents[f.token] ?: emptyList()) { (path, size) ->
                    Row(Modifier.fillMaxWidth().clickable(enabled = busy == null) { open(f.token, path) }.padding(vertical = 9.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Icon(when { isImage(path) -> Icons.Default.Image; isText(path) -> Icons.Default.Description
                                    else -> Icons.Default.InsertDriveFile }, null, tint = Muted)
                        Spacer(Modifier.width(10.dp))
                        Text(path, Modifier.weight(1f), fontSize = 14.sp)
                        Text(human(size), color = Muted, fontSize = 12.sp)
                    }
                }
            }
            item { Spacer(Modifier.height(40.dp)) }
        }
    }
}

@Composable
private fun Dialog(onClose: () -> Unit, title: String, content: @Composable () -> Unit) {
    androidx.compose.ui.window.Dialog(onDismissRequest = onClose,
        properties = androidx.compose.ui.window.DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(Modifier.fillMaxSize(), color = Bg) {
            Column(Modifier.padding(12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(title, Modifier.weight(1f), color = Gold)
                    IconButton(onClick = onClose) { Icon(Icons.Default.Close, "Close") }
                }
                Column(Modifier.verticalScroll(rememberScrollState())) { content() }
            }
        }
    }
}
