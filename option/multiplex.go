package option

type Multiplex struct {
	Enabled  bool   `json:"enabled"`
	Padding  bool   `json:"padding"`
	Protocol string `json:"protocol"`
	Brutal   struct {
		Enabled bool   `json:"enabled"`
		Up      uint64 `json:"up_mbps"`
		Down    uint64 `json:"down_mbps"`
	} `json:"brutal"`
}
