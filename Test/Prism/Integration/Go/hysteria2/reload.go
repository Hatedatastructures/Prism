package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

// reloadExchange 设置读取截止时间，发送数据报并校验回显载荷。
// 连接由调用方关闭。
func reloadExchange(conn net.PacketConn, target net.Addr, payload string) error {
	if err := conn.SetReadDeadline(time.Now().Add(8 * time.Second)); err != nil {
		return err
	}
	written, err := conn.WriteTo([]byte(payload), target)
	if err != nil {
		return err
	}
	if written != len(payload) {
		return io.ErrShortWrite
	}
	buffer := make([]byte, 128)
	count, _, err := conn.ReadFrom(buffer)
	if err != nil {
		return err
	}
	if string(buffer[:count]) != payload {
		return errors.New("datagram payload mismatch")
	}
	return nil
}

// tryReloadAssociation 创建客户端和数据报关联，交换一次载荷后关闭两者。
func tryReloadAssociation(server, password, serverName string, target net.Addr, payload string) error {
	client, err := newClientWithServerName(server, password, serverName)
	if err != nil {
		return err
	}
	defer client.CloseWithError(errors.New("fixture finished"))
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	conn, err := client.ListenPacket(ctx)
	cancel()
	if err != nil {
		return err
	}
	defer conn.Close()
	return reloadExchange(conn, target, payload)
}

// runReload 验证重载前后旧关联、新配置和过期配置的行为。
// 它等待标准输入信号后继续，并在退出时关闭客户端与回显端。
func runReload(server, password string) error {
	if password == "" {
		return errors.New("reload fixture credential missing")
	}
	echo, err := startUDPEcho()
	if err != nil {
		return fmt.Errorf("UDP echo: %w", err)
	}
	defer echo.close()
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(echo.port())}
	oldClient, err := newClientWithServerName(server, password, "before.example")
	if err != nil {
		return err
	}
	defer oldClient.CloseWithError(errors.New("fixture finished"))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	oldConn, err := oldClient.ListenPacket(ctx)
	cancel()
	if err != nil {
		return fmt.Errorf("old association: %w", err)
	}
	defer oldConn.Close()
	if err = reloadExchange(oldConn, target, "before-reload"); err != nil {
		return fmt.Errorf("old association before reload: %w", err)
	}
	if err = tryReloadAssociation(server, password, "after.example", target, "before-reload-new-sni"); err == nil {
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
	newClient, err := newClientWithServerName(server, password, "after.example")
	if err != nil {
		return err
	}
	defer newClient.CloseWithError(errors.New("fixture finished"))
	ctx, cancel = context.WithTimeout(context.Background(), 15*time.Second)
	newConn, newErr := newClient.ListenPacket(ctx)
	cancel()
	if newErr == nil {
		newErr = reloadExchange(newConn, target, "after-reload-new")
		_ = newConn.Close()
	}
	fmt.Printf("NEW_ASSOCIATION_NEW_SNI=%t\n", newErr == nil)
	staleErr := tryReloadAssociation(server, password, "before.example", target, "after-reload-stale")
	staleRejected := staleErr != nil
	fmt.Printf("NEW_ASSOCIATION_OLD_SNI_DID_NOT_COMPLETE=%t\n", staleRejected)
	packets, bytes, digest := echo.summary()
	fmt.Printf("TARGET_PACKETS=%d TARGET_BYTES=%d TARGET_SHA256=%s\n", packets, bytes, digest)
	if oldErr != nil || newErr != nil || !staleRejected {
		return fmt.Errorf("reload behavior old=%v new=%v staleRejected=%t", oldErr, newErr, staleRejected)
	}
	if packets != 3 {
		return fmt.Errorf("expected three target packets, received %d", packets)
	}
	fmt.Println("PASS: Hysteria2 reload preserved old association and published new SNI")
	return nil
}
