package receipt

type Counters struct {
	TokensIn         int64 `json:"tokens_in"`
	TokensOut        int64 `json:"tokens_out"`
	TokensCacheRead  int64 `json:"tokens_cache_read"`
	TokensCacheWrite int64 `json:"tokens_cache_write"`
	CostMicros       int64 `json:"cost_micros"`
	Requests         int64 `json:"requests"`
	APIDurationMS    int64 `json:"api_duration_ms"`
}

func (c Counters) IsZero() bool {
	return c == Counters{}
}

func (c Counters) Add(o Counters) Counters {
	return Counters{
		TokensIn:         c.TokensIn + o.TokensIn,
		TokensOut:        c.TokensOut + o.TokensOut,
		TokensCacheRead:  c.TokensCacheRead + o.TokensCacheRead,
		TokensCacheWrite: c.TokensCacheWrite + o.TokensCacheWrite,
		CostMicros:       c.CostMicros + o.CostMicros,
		Requests:         c.Requests + o.Requests,
		APIDurationMS:    c.APIDurationMS + o.APIDurationMS,
	}
}

func (c Counters) Since(prev Counters) Counters {
	sub := func(a, b int64) int64 { return max(a-b, 0) }
	return Counters{
		TokensIn:         sub(c.TokensIn, prev.TokensIn),
		TokensOut:        sub(c.TokensOut, prev.TokensOut),
		TokensCacheRead:  sub(c.TokensCacheRead, prev.TokensCacheRead),
		TokensCacheWrite: sub(c.TokensCacheWrite, prev.TokensCacheWrite),
		CostMicros:       sub(c.CostMicros, prev.CostMicros),
		Requests:         sub(c.Requests, prev.Requests),
		APIDurationMS:    sub(c.APIDurationMS, prev.APIDurationMS),
	}
}

func (c Counters) Totals() *Totals {
	return &Totals{
		TokensIn:         c.TokensIn,
		TokensOut:        c.TokensOut,
		TokensCacheRead:  c.TokensCacheRead,
		TokensCacheWrite: c.TokensCacheWrite,
		CostUSD:          float64(c.CostMicros) / 1e6,
		Requests:         c.Requests,
		APIDurationMS:    c.APIDurationMS,
	}
}

func NewUsage(delta, total Counters, models []string, source string) *Usage {
	return &Usage{
		TokensIn:         delta.TokensIn,
		TokensOut:        delta.TokensOut,
		TokensCacheRead:  delta.TokensCacheRead,
		TokensCacheWrite: delta.TokensCacheWrite,
		CostUSD:          float64(delta.CostMicros) / 1e6,
		Requests:         delta.Requests,
		APIDurationMS:    delta.APIDurationMS,
		Models:           models,
		Source:           source,
		Totals:           total.Totals(),
	}
}
