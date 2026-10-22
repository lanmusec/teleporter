package gateway

import (
	"encoding/json"
	"os"

	"github.com/lanmusec/teleporter/shared/regclient"
)

// saveStateCache 原子写入控制面快照（兼作重启后的入网凭据与降级依据）。
func saveStateCache(path string, st *regclient.State) error {
	if path == "" || st == nil {
		return nil
	}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadStateCache(path string) *regclient.State {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var st regclient.State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil
	}
	if st.Revision == 0 {
		return nil
	}
	return &st
}
