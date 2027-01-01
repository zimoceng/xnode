//go:build !unix

package main

func sdNotify(_ string) error { return nil }
