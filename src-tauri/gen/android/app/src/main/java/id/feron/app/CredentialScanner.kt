package id.feron.app

import android.app.Activity
import android.content.Intent
import androidx.activity.result.ActivityResult
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Channel
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import java.util.concurrent.atomic.AtomicReference

@InvokeArg
class WatchOffersArgs {
  lateinit var onOffer: Channel
}

@TauriPlugin
class CredentialScanner(private val host: Activity) : Plugin(host) {
  private val pendingOffer = AtomicReference(credentialOffer(host.intent))
  @Volatile private var offerListener: Channel? = null

  override fun onNewIntent(intent: Intent) {
    val offer = credentialOffer(intent) ?: return
    pendingOffer.set(offer)
    offerListener?.send(JSObject())
  }

  @Command
  fun watchOffers(invoke: Invoke) {
    offerListener = invoke.parseArgs(WatchOffersArgs::class.java).onOffer
    if (pendingOffer.get() != null) offerListener?.send(JSObject())
    invoke.resolve()
  }

  @Command
  fun takeOffer(invoke: Invoke) {
    val result = JSObject()
    pendingOffer.getAndSet(null)?.let { result.put("contents", it) }
    invoke.resolve(result)
  }

  private fun credentialOffer(intent: Intent?): String? =
    intent?.takeIf { it.action == Intent.ACTION_VIEW && it.data?.scheme == "openid-credential-offer" }
      ?.dataString?.takeIf { it.length <= 4096 }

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
