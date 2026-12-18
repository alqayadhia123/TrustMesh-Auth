package com.trustmesh.auth

import android.app.Application
import com.posthog.PostHog
import com.posthog.android.PostHogAndroid
import com.posthog.android.PostHogAndroidConfig

/** Initializes PostHog with privacy-first defaults. */
class TrustMeshApplication : Application() {
  override fun onCreate() {
    super.onCreate()
    val token = BuildConfig.POSTHOG_PROJECT_TOKEN.trim()
    // The Secrets Gradle Plugin cannot emit a valid BuildConfig string from an empty default.
    // Keep analytics disabled in CI and fresh checkouts until a real ingestion token is configured.
    if (token.isEmpty() || token == "disabled") return

    val config = PostHogAndroidConfig(
      projectToken = token,
      host = "https://us.i.posthog.com"
    ).apply {
      captureApplicationLifecycleEvents = false
      captureDeepLinks = false
      captureScreenViews = false
      capturePushNotificationSubscriptions = false
      capturePushNotificationOpened = false
      sessionReplay = false
      disableGeoIp = true
      setDefaultPersonProperties = false
      preloadFeatureFlags = false
      surveys = false
    }
    PostHogAndroid.setup(this, config)
    PostHog.capture("trustmesh_app_opened", properties = mapOf("app_version" to BuildConfig.VERSION_NAME))
  }
}
