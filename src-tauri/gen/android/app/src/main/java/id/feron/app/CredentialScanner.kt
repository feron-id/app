package id.feron.app

import android.app.Activity
import androidx.activity.result.ActivityResult
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions

@TauriPlugin
class CredentialScanner(private val host: Activity) : Plugin(host) {
  @Command
  fun scan(invoke: Invoke) {
    val options = ScanOptions()
      .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
      .setPrompt("Scan the QR code on the credential claim page")
      .setBeepEnabled(false)
      .setBarcodeImageEnabled(false)

    host.runOnUiThread {
      startActivityForResult(invoke, options.createScanIntent(host), "scanFinished")
    }
  }

  @ActivityCallback
  fun scanFinished(invoke: Invoke, result: ActivityResult) {
    val contents = ScanContract().parseResult(result.resultCode, result.data).contents
    val response = JSObject()
    if (contents != null) {
      response.put("contents", contents)
    }
    invoke.resolve(response)
  }
}
