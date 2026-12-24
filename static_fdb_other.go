//go:build !linux

package main

import (
	"context"
	"fmt"
)

func staticFDBBootID() (string, error) {
	return "", fmt.Errorf("static FDB management requires Linux")
}

func (nativeLinks) inspectFDB(context.Context, staticFDBEntry) (staticFDBPresence, error) {
	return fdbAbsent, fmt.Errorf("static FDB management requires Linux")
}

func (nativeLinks) addFDB(context.Context, staticFDBEntry) error {
	return fmt.Errorf("static FDB management requires Linux")
}

func (nativeLinks) deleteFDB(context.Context, staticFDBEntry) error {
	return fmt.Errorf("static FDB management requires Linux")
}
