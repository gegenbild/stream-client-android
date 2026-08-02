package com.limelight

import com.google.zxing.BarcodeFormat
import java.util.jar.Manifest
import org.junit.Assert.assertEquals
import org.junit.Test

/** Verifies that the embedded wrapper cannot downgrade Artemis to its stale decoder core. */
class QrDependencyBoundaryTest {
    /** The JVM test runtime resolves the explicitly pinned ZXing Core release. */
    @Test
    fun runtimeUsesPinnedZxingCore() {
        val manifests =
            requireNotNull(BarcodeFormat::class.java.classLoader)
                .getResources(MANIFEST_RESOURCE)
                .toList()
        val coreManifest =
            manifests.firstNotNullOfOrNull { resource ->
                resource.openStream().use { stream ->
                    Manifest(stream)
                        .mainAttributes
                        .takeIf {
                            it.getValue(BUNDLE_SYMBOLIC_NAME) == ZXING_CORE_SYMBOLIC_NAME
                        }
                }
            }

        assertEquals(
            ZXING_CORE_VERSION,
            requireNotNull(coreManifest).getValue(BUNDLE_VERSION),
        )
    }

    private companion object {
        const val MANIFEST_RESOURCE = "META-INF/MANIFEST.MF"
        const val BUNDLE_SYMBOLIC_NAME = "Bundle-SymbolicName"
        const val BUNDLE_VERSION = "Bundle-Version"
        const val ZXING_CORE_SYMBOLIC_NAME = "com.google.zxing.core"
        const val ZXING_CORE_VERSION = "3.5.4"
    }
}
