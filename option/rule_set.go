package option

import "time"

type RuleSet struct {
	Name     string        `yaml:"name"`
	Type     string        `yaml:"type"`
	Format   string        `yaml:"format"`
	Path     string        `yaml:"path"`
	URL      string        `yaml:"url"`
	Interval time.Duration `yaml:"update-interval"`
}
