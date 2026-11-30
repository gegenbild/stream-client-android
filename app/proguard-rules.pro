-dontobfuscate

# The JNI adapter resolves protocol DTO constructors and callback methods by name.
-keep class com.limelight.nvstream.jni.ProtocolV1Bridge** { *; }
-keep class com.limelight.binding.audio.OpusEncoder { *; }

# The instrumentation APK is shrunk separately from the target APK. Keep the security boundary
# exercised by physical-device gates even before every entry point is wired into production UI.
-keep class com.limelight.nvstream.quic.** {*;}

# Android instrumentation is a separately shrunk APK. Keep the Kotlin facades that the test
# runner calls across the target/test APK boundary.
-keep class kotlin.LazyKt {*;}
-keep class kotlin.coroutines.intrinsics.IntrinsicsKt {*;}
-keep class kotlin.time.Duration {*;}
-keep class kotlin.time.DurationKt {*;}
-keep class kotlin.time.DurationUnit {*;}
