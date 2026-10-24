package platform

import "github.com/lanmusec/teleporter/porter/nethelper/internal/model"

// Machine-readable errors are wrapped in model.Error so the control layer
// forwards the code to the desktop UI (see TunReason).
func errPermission(operation string) error {
	return &model.Error{Code: "permission_denied", Message: "TUN net-helper " + operation + " requires administrator privileges"}
}

func errUnsupported(message string) error {
	return &model.Error{Code: "unsupported", Message: message}
}

func errDNSConflict(message string) error {
	return &model.Error{Code: "dns_conflict", Message: message}
}

func errRouteConflict(message string) error {
	return &model.Error{Code: "route_conflict", Message: message}
}
