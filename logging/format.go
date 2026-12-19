package logging

import (
	"log/slog"
	"strings"
)

func formatEvent(r slog.Record) slog.Record {
	module, action, ok := strings.Cut(r.Message, ".")
	if !ok {
		return r
	}
	switch module {
	case "connection", "udp", "inbound", "auth", "route", "dial", "listener", "state":
	case "dns":
		module = "DNS"
	case "panel":
		module = "XBoard"
	case "service":
		module = "Mio"
	default:
		return r
	}
	line := slog.NewRecord(r.Time, r.Level, "", r.PC)
	var name, duration, users string
	var id, network, inbound, protocol, user, dst, rule, outbound, source, elapsed string
	r.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case "name":
			name = a.Value.String()
		case "users":
			users = a.Value.String()
		case "duration_ms":
			duration = a.Value.String() + "ms"
		case "id":
			id = "[" + a.Value.String() + "] "
		case "network":
			network = strings.ToUpper(a.Value.String())
		case "inbound":
			inbound = a.Value.String()
		case "user":
			user = "user=" + a.Value.String()
		case "protocol":
			protocol = a.Value.String()
		case "source":
			source = "from " + a.Value.String()
		case "destination":
			dst = a.Value.String()
		case "rule":
			rule = "match " + a.Value.String()
		case "outbound":
			outbound = "using " + a.Value.String()
		case "elapsed_ms":
			elapsed = " (" + a.Value.String() + "ms)"
		default:
			line.AddAttrs(a)
		}
		return true
	})
	if module == "connection" || module == "udp" {
		module = network
	}
	var text strings.Builder
	text.WriteString(id + "[" + module + "]")
	add := func(value string) {
		if value != "" {
			text.WriteByte(' ')
			text.WriteString(value)
		}
	}
	add(inbound)
	add(name)
	add(protocol)
	switch r.Message {
	case "service.started":
		add("started in " + duration)
		duration = ""
	case "panel.loaded", "panel.updated", "panel.restored":
		unit := "users"
		if users == "1" {
			unit = "user"
		}
		add(action + " " + users + " " + unit)
		users = ""
	case "connection.open", "udp.peer_open", "connection.rejected", "connection.failed":
		add(user)
		if dst != "" {
			add("--> " + dst)
		}
		add(rule)
		add(outbound)
		switch action {
		case "rejected":
			add("reject")
		case "failed":
			add("failed")
		}
	case "route.selected", "route.skipped":
		add(dst)
		add(rule)
		add(outbound)
		if action == "skipped" {
			add("reject candidate_skipped")
		}
	case "inbound.accepted":
		add("connection")
		add(source)
	default:
		add(strings.ReplaceAll(action, "_", " "))
		add(user)
		add(dst)
		add(source)
		add(rule)
		add(outbound)
		if network != "" && network != module {
			add("network=" + strings.ToLower(network))
		}
	}
	if users != "" {
		add("users=" + users)
	}
	if duration != "" {
		add("(" + duration + ")")
	}
	text.WriteString(elapsed)
	line.Message = text.String()
	return line
}
