//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	policyKey           = `Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings`
	winProxyOverride    = "localhost;127.0.0.1;::1;*.local;169.254.*"
)

type winStringValue struct {
	Exists bool   `json:"exists"`
	Value  string `json:"value,omitempty"`
}

type winDWORDValue struct {
	Exists bool   `json:"exists"`
	Value  uint32 `json:"value,omitempty"`
}

type winSnapshot struct {
	ProxyEnable   winDWORDValue  `json:"proxy_enable"`
	ProxyServer   winStringValue `json:"proxy_server"`
	ProxyOverride winStringValue `json:"proxy_override"`
	AutoConfigURL winStringValue `json:"auto_config_url"`
	AutoDetect    winDWORDValue  `json:"auto_detect"`
}

type windowsBackend struct {
	log *slog.Logger
}

func newBackend(log *slog.Logger) (Backend, error) {
	return &windowsBackend{log: log}, nil
}

func (b *windowsBackend) Name() string { return "windows" }

func (b *windowsBackend) Preflight(ctx context.Context) error {
	_ = ctx
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, policyKey, registry.QUERY_VALUE)
	if err == nil {
		defer key.Close()
		value, _, err := key.GetIntegerValue("ProxySettingsPerUser")
		if err == nil && value == 0 {
			return errors.New("system proxy is managed by group policy (ProxySettingsPerUser=0)")
		}
	}
	key, err = registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("open Internet Settings: %w", err)
	}
	key.Close()
	return nil
}

func (b *windowsBackend) Capture(ctx context.Context) (json.RawMessage, error) {
	_ = ctx
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return nil, fmt.Errorf("open Internet Settings: %w", err)
	}
	defer key.Close()
	snap := winSnapshot{
		ProxyEnable:   readDWORD(key, "ProxyEnable"),
		ProxyServer:   readString(key, "ProxyServer"),
		ProxyOverride: readString(key, "ProxyOverride"),
		AutoConfigURL: readString(key, "AutoConfigURL"),
		AutoDetect:    readDWORD(key, "AutoDetect"),
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func (b *windowsBackend) Apply(ctx context.Context, target Target, snapshot json.RawMessage) error {
	_ = ctx
	ports, err := target.ports()
	if err != nil {
		return err
	}
	var snap winSnapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return fmt.Errorf("parse WinINet snapshot: %w", err)
	}
	_ = snap
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open Internet Settings for write: %w", err)
	}
	defer key.Close()
	server := fmt.Sprintf("http=127.0.0.1:%d;https=127.0.0.1:%d;socks=127.0.0.1:%d", ports.HTTP, ports.HTTP, ports.SOCKS)
	if err := key.SetStringValue("ProxyServer", server); err != nil {
		return err
	}
	if err := key.SetStringValue("ProxyOverride", winProxyOverride); err != nil {
		return err
	}
	if err := key.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	if err := key.SetDWordValue("AutoDetect", 0); err != nil {
		return err
	}
	if err := key.DeleteValue("AutoConfigURL"); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	notifyWinINet()
	return nil
}

func (b *windowsBackend) Restore(ctx context.Context, target Target, snapshot json.RawMessage) (RestoreReport, error) {
	_ = ctx
	ports, err := target.ports()
	if err != nil {
		return RestoreReport{}, err
	}
	var snap winSnapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return RestoreReport{}, fmt.Errorf("parse WinINet snapshot: %w", err)
	}
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return RestoreReport{}, fmt.Errorf("open Internet Settings for write: %w", err)
	}
	defer key.Close()
	currentServer, _ := readStringValue(key, "ProxyServer")
	expectedServer := fmt.Sprintf("http=127.0.0.1:%d;https=127.0.0.1:%d;socks=127.0.0.1:%d", ports.HTTP, ports.HTTP, ports.SOCKS)
	currentOverride, _ := readStringValue(key, "ProxyOverride")
	currentEnable, _ := readDWORDValue(key, "ProxyEnable")
	currentAutoDetect, _ := readDWORDValue(key, "AutoDetect")
	_, _, autoConfigErr := key.GetStringValue("AutoConfigURL")
	report := RestoreReport{}

	if currentEnable.Exists && currentEnable.Value == 1 {
		if err := writeDWORD(key, "ProxyEnable", snap.ProxyEnable); err != nil {
			return report, err
		}
	} else {
		report.Conflicts = append(report.Conflicts, "ProxyEnable changed by another program")
	}
	if currentServer == expectedServer {
		if err := writeString(key, "ProxyServer", snap.ProxyServer); err != nil {
			return report, err
		}
	} else {
		report.Conflicts = append(report.Conflicts, "ProxyServer changed by another program")
	}
	if currentOverride == winProxyOverride {
		if err := writeString(key, "ProxyOverride", snap.ProxyOverride); err != nil {
			return report, err
		}
	} else {
		report.Conflicts = append(report.Conflicts, "ProxyOverride changed by another program")
	}
	if errors.Is(autoConfigErr, registry.ErrNotExist) {
		if err := writeString(key, "AutoConfigURL", snap.AutoConfigURL); err != nil {
			return report, err
		}
	} else {
		report.Conflicts = append(report.Conflicts, "AutoConfigURL changed by another program")
	}
	if currentAutoDetect.Exists && currentAutoDetect.Value == 0 {
		if err := writeDWORD(key, "AutoDetect", snap.AutoDetect); err != nil {
			return report, err
		}
	} else {
		report.Conflicts = append(report.Conflicts, "AutoDetect changed by another program")
	}
	notifyWinINet()
	return report, nil
}

func readString(key registry.Key, name string) winStringValue {
	value, err := readStringValue(key, name)
	if err != nil {
		return winStringValue{}
	}
	return winStringValue{Exists: true, Value: value}
}

func readStringValue(key registry.Key, name string) (string, error) {
	value, _, err := key.GetStringValue(name)
	return value, err
}

func readDWORD(key registry.Key, name string) winDWORDValue {
	value, err := readDWORDValue(key, name)
	if err != nil {
		return winDWORDValue{}
	}
	return value
}

func readDWORDValue(key registry.Key, name string) (winDWORDValue, error) {
	value, _, err := key.GetIntegerValue(name)
	if err != nil {
		return winDWORDValue{}, err
	}
	return winDWORDValue{Exists: true, Value: uint32(value)}, nil
}

func writeString(key registry.Key, name string, value winStringValue) error {
	if !value.Exists {
		err := key.DeleteValue(name)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	return key.SetStringValue(name, value.Value)
}

func writeDWORD(key registry.Key, name string, value winDWORDValue) error {
	if !value.Exists {
		err := key.DeleteValue(name)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	return key.SetDWordValue(name, value.Value)
}

func notifyWinINet() {
	wininet := windows.NewLazySystemDLL("wininet.dll")
	internetSetOption := wininet.NewProc("InternetSetOptionW")
	_, _, _ = internetSetOption.Call(0, 39, 0, 0) // INTERNET_OPTION_SETTINGS_CHANGED
	_, _, _ = internetSetOption.Call(0, 37, 0, 0) // INTERNET_OPTION_REFRESH

	user32 := windows.NewLazySystemDLL("user32.dll")
	sendMessageTimeout := user32.NewProc("SendMessageTimeoutW")
	ptr, err := windows.UTF16PtrFromString(internetSettingsKey)
	if err != nil {
		return
	}
	var result uintptr
	_, _, _ = sendMessageTimeout.Call(
		0xffff, // HWND_BROADCAST
		0x001a, // WM_SETTINGCHANGE
		0,
		uintptr(unsafe.Pointer(ptr)),
		0x0002, // SMTO_ABORTIFHUNG
		1000,
		uintptr(unsafe.Pointer(&result)),
	)
}
