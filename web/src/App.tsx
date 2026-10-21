import { Navigate, Route, Routes } from 'react-router-dom'
import { AuthProvider, RequireAuth } from './auth'
import ConsoleLayout from './layout/ConsoleLayout'
import PlatformLayout from './layout/PlatformLayout'
import ApiTokens from './pages/ApiTokens'
import Invite from './pages/Invite'
import Login from './pages/Login'
import NetworkDetail from './pages/NetworkDetail'
import Networks from './pages/Networks'
import Overview from './pages/Overview'
import PlatformAdminsPage from './pages/platform/PlatformAdmins'
import PlatformAuditPage from './pages/platform/PlatformAudit'
import PlatformOverviewPage from './pages/platform/PlatformOverview'
import PlatformRelaysPage from './pages/platform/PlatformRelays'
import PlatformTeamsPage from './pages/platform/PlatformTeams'
import PlatformUsersPage from './pages/platform/PlatformUsers'
import Relays from './pages/Relays'
import ResetPassword from './pages/ResetPassword'
import Signup from './pages/Signup'
import TeamSettings from './pages/TeamSettings'
import Tokens from './pages/Tokens'
import VerifyEmail from './pages/VerifyEmail'
import { PlatformProvider, RequirePlatformAdmin } from './platform'

export default function App() {
  return (
    <AuthProvider>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="/signup" element={<Signup />} />
        <Route path="/verify" element={<VerifyEmail />} />
        <Route path="/reset" element={<ResetPassword />} />
        <Route path="/invite" element={<Invite />} />
        <Route
          element={
            <RequireAuth>
              <ConsoleLayout />
            </RequireAuth>
          }
        >
          <Route index element={<Overview />} />
          <Route path="/networks" element={<Networks />} />
          <Route path="/networks/:id" element={<NetworkDetail />} />
          <Route path="/tokens" element={<Tokens />} />
          <Route path="/relays" element={<Relays />} />
          <Route path="/team" element={<TeamSettings />} />
          <Route path="/api-tokens" element={<ApiTokens />} />
        </Route>
        <Route
          path="/platform"
          element={
            <RequirePlatformAdmin>
              <PlatformProvider>
                <PlatformLayout />
              </PlatformProvider>
            </RequirePlatformAdmin>
          }
        >
          <Route index element={<PlatformOverviewPage />} />
          <Route path="users" element={<PlatformUsersPage />} />
          <Route path="teams" element={<PlatformTeamsPage />} />
          <Route path="relays" element={<PlatformRelaysPage />} />
          <Route path="admins" element={<PlatformAdminsPage />} />
          <Route path="audit" element={<PlatformAuditPage />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </AuthProvider>
  )
}
