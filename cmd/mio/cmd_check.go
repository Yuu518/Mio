package main

import (
	"fmt"

	"mio"
	"mio/include"
	"mio/option"
)

func checkConfig(c option.Options) error {
	if err := mio.Check(c, include.Lookup); err != nil {
		return err
	}
	if err := checkCache(c.State.Path); err != nil {
		return fmt.Errorf("state.path %q: %w", c.State.Path, err)
	}
	if !c.Log.File() {
		fmt.Println("configuration OK")
	}
	return nil
}
