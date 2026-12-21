package route

import (
	"mio/adapter"
	"mio/option"
	"mio/route/rule"
)

type Router struct {
	Table   *rule.Table
	Clients map[string]*adapter.Client
	dns     []dnsRule
}

type dnsRule struct {
	match  *rule.Table
	server string
}

func (r *Router) AddDNSRule(match option.Rule, server string) error {
	var c option.Options
	c.Route.Final = "reject"
	c.Route.Rules = []option.Rule{match}
	table, err := rule.New(c)
	if err != nil {
		return err
	}
	r.dns = append(r.dns, dnsRule{table, server})
	return nil
}
