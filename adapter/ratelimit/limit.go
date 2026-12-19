package ratelimit

import (
	"context"

	"golang.org/x/time/rate"
)

type Limiter struct{ limit *rate.Limiter }

func New(bytesPerSecond int64, burst int) *Limiter {
	if bytesPerSecond == 0 {
		return nil
	}
	return &Limiter{rate.NewLimiter(rate.Limit(bytesPerSecond), burst)}
}
func (l *Limiter) WaitN(ctx context.Context, n int) error { return l.limit.WaitN(ctx, n) }
