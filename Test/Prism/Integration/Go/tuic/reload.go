package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/metacubex/quic-go"
)

// reloadExchange 使用现有连接发送数据报，并在八秒内核对回显。
// 连接由调用方持有和关闭。
func reloadExchange(conn *quic.Conn, target *net.UDPAddr, payload string) error {
	frame, err := makeDatagramFrame(target, []byte(payload))
	if err != nil {
		return err
	}
	if err = conn.SendDatagram(frame); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	received, err := conn.ReceiveDatagram(ctx)
	if err != nil {
		return err
	}
	_, err = readDatagramPayload(received, []byte(payload))
	return err
}

// tryReloadAssociation 新建连接并发送认证帧，交换一次数据报后关闭连接。
func tryReloadAssociation(options clientOptions, target *net.UDPAddr, payload string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := openAuthenticated(ctx, options, options.Password)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "fixture finished")
	return reloadExchange(conn, target, payload)
}

// runReload 验证重载前后旧连接、新配置与过期配置的数据报行为。
// 它等待标准输入信号后继续，并在结束时关闭旧连接和回显端。
func runReload(options clientOptions) error {
	if options.Password == "" || options.Uuid == "" {
		return errors.New("reload fixture credential missing")
	}
	echo, err := startUDPEcho()
	if err != nil {
		return err
	}
	defer echo.close()
	target := echo.conn.LocalAddr().(*net.UDPAddr)
	options.ServerName = "before.example"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	oldConn, err := openAuthenticated(ctx, options, options.Password)
	cancel()
	if err != nil {
		return fmt.Errorf("old connection: %w", err)
	}
	defer oldConn.CloseWithError(0, "fixture finished")
	if err = reloadExchange(oldConn, target, "before-reload"); err != nil {
		return fmt.Errorf("old association before reload: %w", err)
	}
	options.ServerName = "after.example"
	if err = tryReloadAssociation(options, target, "before-reload-new-sni"); err == nil {
		return errors.New("new SNI already worked before reload")
	}
	fmt.Println("NEW_SNI_BEFORE_RELOAD_DID_NOT_COMPLETE=true")
	fmt.Println("OLD_ASSOCIATION_READY=true")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil || line != "RELOAD_APPLIED\n" {
		return errors.New("reload control signal missing")
	}
	oldErr := reloadExchange(oldConn, target, "after-reload-old")
	fmt.Printf("OLD_ASSOCIATION_AFTER_RELOAD=%t\n", oldErr == nil)
	newErr := tryReloadAssociation(options, target, "after-reload-new")
	fmt.Printf("NEW_ASSOCIATION_NEW_SNI=%t\n", newErr == nil)
	options.ServerName = "before.example"
	staleErr := tryReloadAssociation(options, target, "after-reload-stale")
	fmt.Printf("NEW_ASSOCIATION_OLD_SNI_DID_NOT_COMPLETE=%t\n", staleErr != nil)
	packets, bytes, digest := echo.summary()
	fmt.Printf("TARGET_PACKETS=%d TARGET_BYTES=%d TARGET_SHA256=%s\n", packets, bytes, digest)
	if oldErr != nil || newErr != nil || staleErr == nil || packets != 3 {
		return fmt.Errorf("reload behavior old=%v new=%v staleDidNotComplete=%t packets=%d", oldErr, newErr, staleErr != nil, packets)
	}
	fmt.Println("PASS: TUIC reload preserved old association and published new SNI")
	return nil
}
