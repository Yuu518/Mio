package snell

import (
	"reflect"

	"github.com/sagernet/sing-snell/snellv6"
)

type profileBatch struct {
	entries map[string]*snellv6.Profile
	head    int
}

type profiles []profileBatch

func profileFields(svc *snellv6.MultiService[int64]) (*map[string]*snellv6.Profile, *int) {
	state := reflect.ValueOf(svc).Elem().FieldByName("state")
	if !state.IsValid() || state.Type().PkgPath() != "sync/atomic" {
		return nil, nil
	}
	load := reflect.NewAt(state.Type(), state.Addr().UnsafePointer()).MethodByName("Load")
	if !load.IsValid() || load.Type().NumIn() != 0 || load.Type().NumOut() != 1 || load.Type().Out(0).Kind() != reflect.Pointer {
		return nil, nil
	}
	current := load.Call(nil)[0].Elem()
	if current.Kind() != reflect.Struct {
		return nil, nil
	}
	cache, head := current.FieldByName("pskProfiles"), current.FieldByName("pskHeadLen")
	if !cache.IsValid() || cache.Type() != reflect.TypeFor[map[string]*snellv6.Profile]() || head.Kind() != reflect.Int {
		return nil, nil
	}
	return (*map[string]*snellv6.Profile)(cache.Addr().UnsafePointer()), (*int)(head.Addr().UnsafePointer())
}

func (previous profiles) update(opts snellv6.ServerOptions, ids []int64, keys [][]byte) (*snellv6.MultiService[int64], profiles, error) {
	scratch, err := snellv6.NewMultiService[int64](opts)
	if err != nil {
		return nil, nil, err
	}
	opts.Mode = snellv6.ModeUnshaped
	svc, err := snellv6.NewMultiService[int64](opts)
	if err != nil {
		return nil, nil, err
	}
	if err = svc.UpdateUsers(ids, keys); err != nil {
		return nil, nil, err
	}
	cache, head := profileFields(svc)
	if cache == nil || *cache != nil {
		return scratch, nil, scratch.UpdateUsers(ids, keys)
	}
	entries := make(map[string]*snellv6.Profile, len(keys))
	if len(previous) > 0 {
		for _, key := range keys {
			entries[string(key)] = nil
		}
	}
	size := min(32, max(1, len(keys)/16))
	next := make(profiles, 0, (len(keys)+size-1)/size)
	add := func(batch profileBatch) {
		for k, profile := range batch.entries {
			entries[k] = profile
		}
		*head = max(*head, batch.head)
		next = append(next, batch)
	}
batches:
	for _, batch := range previous {
		for k := range batch.entries {
			if _, ok := entries[k]; !ok {
				continue batches
			}
		}
		add(batch)
	}
	users := make([]int64, 0, size)
	missing := make([][]byte, 0, size)
	for i, key := range keys {
		if entries[string(key)] == nil {
			users = append(users, ids[i])
			missing = append(missing, key)
		}
		if len(users) == 0 || len(users) < size && i+1 < len(keys) {
			continue
		}
		if err = scratch.UpdateUsers(users, missing); err != nil {
			return nil, nil, err
		}
		group, length := profileFields(scratch)
		if group == nil || len(*group) != len(users) || *length <= 0 {
			return scratch, nil, scratch.UpdateUsers(ids, keys)
		}
		add(profileBatch{*group, *length})
		users, missing = users[:0], missing[:0]
	}
	*cache = entries
	svc.Service = scratch.Service
	return svc, next, nil
}
