package com.limelight

import android.app.Activity
import android.content.Context
import android.os.Bundle
import android.view.WindowManager
import com.google.zxing.ResultPoint
import com.journeyapps.barcodescanner.BarcodeCallback
import com.journeyapps.barcodescanner.BarcodeResult
import com.journeyapps.barcodescanner.CaptureActivity
import com.journeyapps.barcodescanner.DecoratedBarcodeView
import java.util.concurrent.atomic.AtomicBoolean

/**
 * App-owned secure camera surface for decoding a protocol-v1 Sunshine invitation QR code.
 *
 * <p>The window is protected before the embedded scanner creates or resumes any camera view, so
 * Android screenshots and ordinary screen recording cannot capture either the scanned bearer or
 * its surrounding camera frame. Decoding remains local inside the embedded ZXing pipeline, and
 * raw text is consumed by [PairingInvitationIntake] before an Activity result is constructed.
 */
class SecurePairingCaptureActivity : CaptureActivity() {
    private val resultClaimed = AtomicBoolean(false)
    private var secureBarcodeView: SecurePairingBarcodeView? = null

    /** Test seam around the shared strict invitation-ingress boundary. */
    internal var pairingInvitationIntake:
        (String) -> PairingInvitationIntakeResult = { invitationUri ->
            PairingInvitationIntake.open(runtimeOrNull(), invitationUri)
        }

    /**
     * Protect the scanner window before constructing any camera-backed UI.
     *
     * @param savedInstanceState Framework state bundle.
     */
    override fun onCreate(savedInstanceState: Bundle?) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
    }

    /**
     * Create the embedded view that intercepts decoded text before JourneyApps builds a result.
     *
     * @return App-owned decorated barcode view.
     */
    override fun initializeContent(): DecoratedBarcodeView {
        val view =
            SecurePairingBarcodeView(this) { contents ->
                onDecodedContents(contents)
            }
        secureBarcodeView = view
        setContentView(view)
        return view
    }

    /**
     * Consume decoded QR text in-process and return only a sanitized intake disposition.
     *
     * @param contents Exact QR contents; no trimming or compatibility parsing is applied.
     */
    internal fun onDecodedContents(contents: String) {
        if (!resultClaimed.compareAndSet(false, true)) {
            return
        }
        secureBarcodeView?.pause()
        val result =
            try {
                pairingInvitationIntake(contents)
            } catch (_: RuntimeException) {
                PairingInvitationIntakeResult.Unavailable
            }
        setResult(
            Activity.RESULT_OK,
            SecurePairingScanContract.resultIntent(result),
        )
        finish()
    }

    /** Release Activity-owned seams after the embedded capture manager closes its camera. */
    override fun onDestroy() {
        try {
            super.onDestroy()
        } finally {
            secureBarcodeView = null
            pairingInvitationIntake = {
                PairingInvitationIntakeResult.Unavailable
            }
        }
    }

    /**
     * Resolve the process runtime only when a decoded QR needs strict parsing.
     *
     * @return Runtime, or `null` when application initialization failed.
     */
    private fun runtimeOrNull() =
        try {
            (application as ArtemisApplication).quicSecurityRuntime
        } catch (_: RuntimeException) {
            null
        }
}

/**
 * Decorated scanner view that withholds raw QR contents from JourneyApps' generic result Intent.
 *
 * @param context Secure capture Activity context.
 * @param decodedContentsConsumer In-process strict invitation consumer.
 */
internal class SecurePairingBarcodeView(
    context: Context,
    private val decodedContentsConsumer: (String) -> Unit,
) : DecoratedBarcodeView(context) {
    /**
     * Wrap the library callback so only viewfinder points, never decoded text, reach it.
     *
     * @param callback Capture-manager callback that must not receive bearer contents.
     */
    override fun decodeSingle(callback: BarcodeCallback) {
        super.decodeSingle(
            object : BarcodeCallback {
                override fun barcodeResult(result: BarcodeResult) {
                    decodedContentsConsumer(result.text ?: "")
                }

                override fun possibleResultPoints(resultPoints: MutableList<ResultPoint>) {
                    callback.possibleResultPoints(resultPoints)
                }
            },
        )
    }
}
