# Application.mk for Moonlight

# Our minimum version is Android 5.0
APP_PLATFORM := android-21

# We support 16KB pages
APP_SUPPORT_FLEXIBLE_PAGE_SIZES := true

# The instance-owned QUIC JNI module is the sole C++ shared library and embeds its runtime.
APP_STL := c++_static
