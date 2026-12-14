package tunservice

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/armanlife/arman-vpn-client/core/internal/logx"
)

// Legacy TUN services from earlier upstream names (Firefox VPN before 1.0.9
// and Arman VPN before the Pani VPN service rename). Installing or removing
// the PaniVPNTun service cleans both up automatically.
var legacyServices = []struct {
	serviceName string
	folder      string
	exeName     string
}{
	{serviceName: "FirefoxVPNTun", folder: "Firefox VPN", exeName: "firefox-vpn-tun.exe"},
	{serviceName: "ArmanVPNTun", folder: "Arman VPN", exeName: "arman-vpn-tun.exe"},
}

// removeLegacy stops and removes any older TUN services and their folders, if
// present; failures are logged, not returned, as the new service does not need
// them.
func removeLegacy(m *mgr.Mgr) {
	pf, pfErr := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	for _, legacy := range legacyServices {
		if s, err := m.OpenService(legacy.serviceName); err == nil {
			if err := stopService(s); err != nil {
				logx.Warn("TUN service: stopping legacy service %s failed err=%s", legacy.serviceName, logx.Err(err))
			}
			if err := s.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
				logx.Warn("TUN service: removing legacy service %s failed err=%s", legacy.serviceName, logx.Err(err))
			}
			s.Close()
		}
		if pfErr != nil {
			continue
		}
		dir := filepath.Join(pf, legacy.folder)
		if _, err := os.Stat(filepath.Join(dir, legacy.exeName)); err != nil {
			continue
		}
		var last error
		for range 20 {
			if last = os.RemoveAll(dir); last == nil {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		if last != nil {
			logx.Warn("TUN service: removing legacy folder %s failed err=%s", dir, logx.Err(last))
		}
	}
}
