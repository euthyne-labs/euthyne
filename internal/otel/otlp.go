package otel

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

var allowed = map[string]bool{
	"session.id":            true,
	"prompt.id":             true,
	"event.name":            true,
	"model":                 true,
	"request_id":            true,
	"input_tokens":          true,
	"output_tokens":         true,
	"cache_read_tokens":     true,
	"cache_creation_tokens": true,
	"cost_usd":              true,
	"cost_usd_micros":       true,
	"duration_ms":           true,
	"type":                  true,
}

const (
	eventAPIRequest = "api_request"
	metricTokens    = "claude_code.token.usage"
	metricCost      = "claude_code.cost.usage"
	temporalityCum  = 2
	maxAttrBytes    = 256
)

type attr struct {
	key   string
	value *anyValue
}

type anyValue struct {
	String *string          `json:"stringValue"`
	Int    *json.RawMessage `json:"intValue"`
	Double *float64         `json:"doubleValue"`
	Bool   *bool            `json:"boolValue"`
}

func (a *attr) UnmarshalJSON(raw []byte) error {
	var kv struct {
		Key   string          `json:"key"`
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(raw, &kv); err != nil {
		return err
	}
	a.key = kv.Key
	if !allowed[kv.Key] || len(kv.Value) == 0 {
		return nil
	}
	var v anyValue
	if err := json.Unmarshal(kv.Value, &v); err != nil {
		return nil
	}
	a.value = &v
	return nil
}

type attrs []attr

func (as attrs) str(key string) string {
	for _, a := range as {
		if a.key == key && a.value != nil && a.value.String != nil && len(*a.value.String) <= maxAttrBytes {
			return *a.value.String
		}
	}
	return ""
}

func (as attrs) num(key string) (float64, bool) {
	for _, a := range as {
		if a.key != key || a.value == nil {
			continue
		}
		switch v := a.value; {
		case v.Double != nil:
			return *v.Double, true
		case v.Int != nil:
			return parseInt(*v.Int)
		case v.String != nil:
			f, err := strconv.ParseFloat(*v.String, 64)
			return f, err == nil
		}
	}
	return 0, false
}

func parseInt(raw json.RawMessage) (float64, bool) {
	s := strings.Trim(string(bytes.TrimSpace(raw)), `"`)
	n, err := strconv.ParseInt(s, 10, 64)
	return float64(n), err == nil
}

func merged(resource, record attrs) attrs {
	return append(append(attrs{}, record...), resource...)
}

type logsRequest struct {
	ResourceLogs []struct {
		Resource struct {
			Attributes attrs `json:"attributes"`
		} `json:"resource"`
		ScopeLogs []struct {
			LogRecords []struct {
				Attributes attrs           `json:"attributes"`
				Body       json.RawMessage `json:"body"`
			} `json:"logRecords"`
		} `json:"scopeLogs"`
	} `json:"resourceLogs"`
}

type metricsRequest struct {
	ResourceMetrics []struct {
		Resource struct {
			Attributes attrs `json:"attributes"`
		} `json:"resource"`
		ScopeMetrics []struct {
			Metrics []struct {
				Name string `json:"name"`
				Sum  *struct {
					DataPoints             []numberPoint   `json:"dataPoints"`
					AggregationTemporality json.RawMessage `json:"aggregationTemporality"`
				} `json:"sum"`
			} `json:"metrics"`
		} `json:"scopeMetrics"`
	} `json:"resourceMetrics"`
}

type numberPoint struct {
	Attributes        attrs            `json:"attributes"`
	AsDouble          *float64         `json:"asDouble"`
	AsInt             *json.RawMessage `json:"asInt"`
	StartTimeUnixNano json.RawMessage  `json:"startTimeUnixNano"`
}

type APIRequest struct {
	Session    string
	RequestID  string
	Model      string
	Input      int64
	Output     int64
	CacheRead  int64
	CacheWrite int64
	CostMicros int64
	DurationMS int64
}

type MetricPoint struct {
	Session    string
	Series     string
	Cumulative bool
	Model      string
	Kind       string
	Value      float64
}

func ParseLogs(body []byte) ([]APIRequest, error) {
	var req logsRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, fmt.Errorf("decode OTLP logs: %w", err)
	}
	var out []APIRequest
	for _, rl := range req.ResourceLogs {
		for _, sl := range rl.ScopeLogs {
			for _, lr := range sl.LogRecords {
				as := merged(rl.Resource.Attributes, lr.Attributes)
				if eventName(as, lr.Body) != eventAPIRequest {
					continue
				}
				session := as.str("session.id")
				if session == "" {
					continue
				}
				r := APIRequest{Session: session, RequestID: as.str("request_id"), Model: as.str("model")}
				r.Input = count(as, "input_tokens")
				r.Output = count(as, "output_tokens")
				r.CacheRead = count(as, "cache_read_tokens")
				r.CacheWrite = count(as, "cache_creation_tokens")
				r.DurationMS = count(as, "duration_ms")
				if micros, ok := as.num("cost_usd_micros"); ok && micros >= 0 {
					r.CostMicros = int64(math.Round(micros))
				} else if usd, ok := as.num("cost_usd"); ok && usd >= 0 {
					r.CostMicros = int64(math.Round(usd * 1e6))
				}
				out = append(out, r)
			}
		}
	}
	return out, nil
}

func ParseMetrics(body []byte) ([]MetricPoint, error) {
	var req metricsRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, fmt.Errorf("decode OTLP metrics: %w", err)
	}
	var out []MetricPoint
	for _, rm := range req.ResourceMetrics {
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				if (m.Name != metricTokens && m.Name != metricCost) || m.Sum == nil {
					continue
				}
				cumulative := temporality(m.Sum.AggregationTemporality) == temporalityCum
				for _, dp := range m.Sum.DataPoints {
					as := merged(rm.Resource.Attributes, dp.Attributes)
					session := as.str("session.id")
					value, ok := dp.value()
					if session == "" || !ok || value < 0 {
						continue
					}
					p := MetricPoint{Session: session, Cumulative: cumulative, Model: as.str("model"), Value: value}
					if m.Name == metricCost {
						p.Kind = "cost"
					} else {
						p.Kind = as.str("type")
					}
					p.Series = strings.Join([]string{m.Name, p.Kind, p.Model, string(dp.StartTimeUnixNano)}, "|")
					out = append(out, p)
				}
			}
		}
	}
	return out, nil
}

func (dp numberPoint) value() (float64, bool) {
	if dp.AsDouble != nil {
		return *dp.AsDouble, true
	}
	if dp.AsInt != nil {
		return parseInt(*dp.AsInt)
	}
	return 0, false
}

func temporality(raw json.RawMessage) int {
	s := strings.Trim(string(bytes.TrimSpace(raw)), `"`)
	switch s {
	case "2", "AGGREGATION_TEMPORALITY_CUMULATIVE":
		return temporalityCum
	}
	return 1
}

func eventName(as attrs, body json.RawMessage) string {
	name := as.str("event.name")
	if name == "" && len(body) > 0 && len(body) < maxAttrBytes {
		var v anyValue
		if json.Unmarshal(body, &v) == nil && v.String != nil {
			name = *v.String
		}
	}
	return strings.TrimPrefix(name, "claude_code.")
}

func count(as attrs, key string) int64 {
	v, ok := as.num(key)
	if !ok || v < 0 {
		return 0
	}
	return int64(math.Round(v))
}

var errUnsupported = errors.New("only OTLP over HTTP with JSON bodies is accepted")
