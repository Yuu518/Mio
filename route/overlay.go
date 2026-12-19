package route

import (
	"errors"
	"fmt"
	"maps"

	"mio/config"
)

func (t *Table) With(rules []config.Rule, outbounds []config.Outbound) (*Table, error) {
	if len(rules)+len(outbounds) == 0 {
		return t, nil
	}
	var c config.Config
	c.Route.Final = t.final
	c.Route.Rules = rules
	for name, bind := range t.binds {
		if o, ok := t.proxies[name]; ok {
			c.Outbounds = append(c.Outbounds, o)
		} else if name != "direct" {
			c.Outbounds = append(c.Outbounds, config.Outbound{Name: name, Type: "direct", Bind: bind})
		}
	}
	for _, o := range outbounds {
		if _, ok := t.binds[o.Name]; ok {
			return nil, errors.New("panel outbound shadows local outbound")
		}
		c.Outbounds = append(c.Outbounds, o)
	}
	added, err := New(c)
	if err != nil {
		return nil, err
	}
	for i := range added.rules {
		added.rules[i].label = fmt.Sprintf("panel[%d]", i)
	}
	table := *t
	table.rules = append(t.rules[:len(t.rules):len(t.rules)], added.rules...)
	table.binds = maps.Clone(added.binds)
	table.proxies = added.proxies
	return &table, nil
}
