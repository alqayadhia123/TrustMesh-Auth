package com.trustmesh.auth.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.Dashboard
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavDestination.Companion.hierarchy
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.trustmesh.auth.R
import com.trustmesh.auth.ui.screens.AttestationEnrollmentScreen
import com.trustmesh.auth.ui.screens.BiometricAuthScreen
import com.trustmesh.auth.ui.screens.DashboardScreen
import com.trustmesh.auth.ui.screens.EvidenceExportScreen
import com.trustmesh.auth.ui.screens.HardwareCapabilityScreen
import com.trustmesh.auth.ui.screens.LoginScreen
import com.trustmesh.auth.ui.screens.VerificationScreen

object TrustMeshRoutes {
  const val ROUTE_LOGIN = "login"
  const val ROUTE_DASHBOARD = "dashboard"
  const val ROUTE_HARDWARE = "hardware"
  const val ROUTE_ENROLLMENT = "enrollment"
  const val ROUTE_BIOMETRIC = "biometric"
  const val ROUTE_VERIFICATION = "verification"
  const val ROUTE_EXPORT = "export"
}

private data class NavDestinationItem(
  val route: String,
  val labelRes: Int,
  val titleRes: Int,
  val icon: ImageVector,
  val testTag: String,
)

private val NAV_ITEMS = listOf(
  NavDestinationItem(
    route = TrustMeshRoutes.ROUTE_DASHBOARD,
    labelRes = R.string.nav_dashboard,
    titleRes = R.string.title_dashboard,
    icon = Icons.Rounded.Dashboard,
    testTag = "nav_dashboard",
  ),
  NavDestinationItem(
    route = TrustMeshRoutes.ROUTE_HARDWARE,
    labelRes = R.string.nav_hardware,
    titleRes = R.string.title_hardware,
    icon = Icons.Rounded.Memory,
    testTag = "nav_hardware",
  ),
  NavDestinationItem(
    route = TrustMeshRoutes.ROUTE_ENROLLMENT,
    labelRes = R.string.nav_enrollment,
    titleRes = R.string.title_enrollment,
    icon = Icons.Rounded.Key,
    testTag = "nav_enrollment",
  ),
  NavDestinationItem(
    route = TrustMeshRoutes.ROUTE_BIOMETRIC,
    labelRes = R.string.nav_biometric,
    titleRes = R.string.title_biometric,
    icon = Icons.Rounded.Fingerprint,
    testTag = "nav_biometric",
  ),
  NavDestinationItem(
    route = TrustMeshRoutes.ROUTE_VERIFICATION,
    labelRes = R.string.nav_verification,
    titleRes = R.string.title_verification,
    icon = Icons.Rounded.VerifiedUser,
    testTag = "nav_verification",
  ),
  NavDestinationItem(
    route = TrustMeshRoutes.ROUTE_EXPORT,
    labelRes = R.string.nav_export,
    titleRes = R.string.title_export,
    icon = Icons.Rounded.Code,
    testTag = "nav_export",
  ),
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TrustMeshApp(
  viewModel: TrustMeshViewModel = viewModel(),
  onLocaleChange: (Boolean) -> Unit = {},
) {
  val uiState by viewModel.uiState.collectAsStateWithLifecycle()
  val navController = rememberNavController()
  val navBackStackEntry by navController.currentBackStackEntryAsState()
  val currentDestination = navBackStackEntry?.destination
  var localeEnglish by rememberSaveable { mutableStateOf(true) }

  val activeItem = NAV_ITEMS.firstOrNull { item ->
    currentDestination?.hierarchy?.any { it.route == item.route } == true
  } ?: NAV_ITEMS.first()

  fun navigateSingleTop(route: String) {
    navController.navigate(route) {
      popUpTo(navController.graph.findStartDestination().id) {
        saveState = true
      }
      launchSingleTop = true
      restoreState = true
    }
  }

  BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
    val useRail = maxWidth >= 700.dp

    Scaffold(
      contentWindowInsets = WindowInsets.safeDrawing,
      topBar = {
        CenterAlignedTopAppBar(
          title = {
            Text(
              text = stringResource(activeItem.titleRes),
              style = MaterialTheme.typography.titleLarge,
              maxLines = 1,
              overflow = TextOverflow.Ellipsis,
            )
          },
          actions = {
            TextButton(
              onClick = {
                localeEnglish = !localeEnglish
                onLocaleChange(localeEnglish)
              },
              modifier = Modifier.testTag("language_toggle"),
            ) {
              Text(if (localeEnglish) "العربية" else "English")
            }
          },
          colors = TopAppBarDefaults.centerAlignedTopAppBarColors(
            containerColor = MaterialTheme.colorScheme.background,
            titleContentColor = MaterialTheme.colorScheme.onBackground,
          ),
        )
      },
      bottomBar = {
        if (!useRail) {
          NavigationBar(
            windowInsets = WindowInsets.navigationBars,
            containerColor = MaterialTheme.colorScheme.surface,
          ) {
            NAV_ITEMS.forEach { item ->
              val selected = currentDestination?.hierarchy?.any { it.route == item.route } == true
              val labelText = stringResource(item.labelRes)
              NavigationBarItem(
                selected = selected,
                onClick = { navigateSingleTop(item.route) },
                icon = { Icon(item.icon, contentDescription = labelText) },
                label = {
                  Text(
                    text = labelText,
                    style = MaterialTheme.typography.labelSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                  )
                },
                modifier = Modifier.testTag(item.testTag),
              )
            }
          }
        }
      },
    ) { innerPadding ->
      Row(
        modifier = Modifier
          .fillMaxSize()
          .padding(innerPadding),
      ) {
        if (useRail) {
          NavigationRail(containerColor = MaterialTheme.colorScheme.surface) {
            NAV_ITEMS.forEach { item ->
              val selected = currentDestination?.hierarchy?.any { it.route == item.route } == true
              val labelText = stringResource(item.labelRes)
              NavigationRailItem(
                selected = selected,
                onClick = { navigateSingleTop(item.route) },
                icon = { Icon(item.icon, contentDescription = labelText) },
                label = { Text(labelText, maxLines = 1) },
                modifier = Modifier.testTag(item.testTag),
              )
            }
          }
        }

        Box(
          modifier = Modifier.weight(1f).fillMaxSize(),
          contentAlignment = Alignment.TopCenter,
        ) {
          NavHost(
            navController = navController,
            startDestination = TrustMeshRoutes.ROUTE_LOGIN,
            modifier = Modifier.widthIn(max = 720.dp).fillMaxSize(),
          ) {
            composable(TrustMeshRoutes.ROUTE_LOGIN) {
              LoginScreen(
                onLogin = { _ ->
                  navController.navigate(TrustMeshRoutes.ROUTE_DASHBOARD) {
                    popUpTo(TrustMeshRoutes.ROUTE_LOGIN) { inclusive = true }
                    launchSingleTop = true
                  }
                },
              )
            }
            composable(TrustMeshRoutes.ROUTE_DASHBOARD) {
              DashboardScreen(
                state = uiState,
                onRefreshCapabilities = { viewModel.refreshCapabilitiesAndIdentity() },
                onNavigateToEnrollment = { navigateSingleTop(TrustMeshRoutes.ROUTE_ENROLLMENT) },
                onNavigateToHardware = { navigateSingleTop(TrustMeshRoutes.ROUTE_HARDWARE) },
              )
            }
            composable(TrustMeshRoutes.ROUTE_HARDWARE) {
              HardwareCapabilityScreen(
                state = uiState,
                onRefreshCapabilities = { viewModel.refreshCapabilitiesAndIdentity() },
              )
            }
            composable(TrustMeshRoutes.ROUTE_ENROLLMENT) {
              AttestationEnrollmentScreen(
                state = uiState,
                onServerUrlChange = viewModel::updateServerUrl,
                onFetchChallenge = viewModel::fetchServerChallenge,
                onApplyManualChallenge = viewModel::applyManualChallengeBase64,
                onSelectKeyTier = viewModel::selectRequestedKeyTier,
                onGenerateKey = viewModel::generateAttestedKey,
                onNavigateToBiometric = { navigateSingleTop(TrustMeshRoutes.ROUTE_BIOMETRIC) },
              )
            }
            composable(TrustMeshRoutes.ROUTE_BIOMETRIC) {
              BiometricAuthScreen(
                state = uiState,
                onPrepareSignature = viewModel::prepareBiometricSignatureObject,
                onAttemptFailed = viewModel::onBiometricAttemptFailed,
                onBiometricOutcome = viewModel::onBiometricOutcome,
                onNavigateToVerification = { navigateSingleTop(TrustMeshRoutes.ROUTE_VERIFICATION) },
              )
            }
            composable(TrustMeshRoutes.ROUTE_VERIFICATION) {
              VerificationScreen(
                state = uiState,
                onSubmitVerification = viewModel::submitEvidenceToVerifier,
                onNavigateToExport = { navigateSingleTop(TrustMeshRoutes.ROUTE_EXPORT) },
              )
            }
            composable(TrustMeshRoutes.ROUTE_EXPORT) {
              EvidenceExportScreen(state = uiState)
            }
          }
        }
      }
    }
  }
}
