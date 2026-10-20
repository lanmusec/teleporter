package httpapi

import (
	"context"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strings"
	"time"
)

// deliver 发送一封纯文本邮件：优先使用注入的 SendMail，否则走 SMTP。
// ctx 是硬性取消信号：真实 SMTP 通过 DialContext + deadline + 连接关闭响应；
// 注入实现必须尊重 ctx（否则最多占用一个有界发送槽位，见 dispatch）。
func (a *authState) deliver(ctx context.Context, to, subject, body string) error {
	if a.sendMail != nil {
		return a.sendMail(ctx, to, subject, body)
	}
	if !a.smtp.Enabled() {
		return fmt.Errorf("smtp not configured")
	}
	return sendSMTP(ctx, a.smtp, to, subject, body)
}

// sendSMTP 通过 net/smtp 发送邮件（显式超时，避免慢 SMTP 拖住调用方）。
// 取消时由 watcher 关闭连接，使阻塞中的 net/smtp 读写立即返回；watcher
// 在发送结束或 ctx 取消后退出，不会残留 goroutine。
func sendSMTP(ctx context.Context, cfg SMTPConfig, to, subject, body string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	addr := net.JoinHostPort(cfg.Host, fmt.Sprint(cfg.Port))
	dialer := net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("smtp dial %s: %w", addr, err)
	}
	deadline := time.Now().Add(30 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return err
	}
	// 取消/超时时强制关闭连接，解除 net/smtp 的阻塞读写；停止信号保证
	// 正常返回后 watcher 及时退出。
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stopWatch:
		}
	}()
	defer close(stopWatch)

	c, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("smtp client: %w", err)
	}
	defer c.Close()

	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(nil); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}
	if cfg.User != "" {
		if err := c.Auth(smtp.PlainAuth("", cfg.User, cfg.Pass, cfg.Host)); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	if err := c.Mail(cfg.From); err != nil {
		return fmt.Errorf("smtp mail: %w", err)
	}
	if err := c.Rcpt(to); err != nil {
		return fmt.Errorf("smtp rcpt: %w", err)
	}
	wc, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	msg := buildMessage(cfg.From, to, subject, body)
	if _, err := wc.Write([]byte(msg)); err != nil {
		wc.Close()
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("smtp close data: %w", err)
	}
	return c.Quit()
}

func buildMessage(from, to, subject, body string) string {
	var b strings.Builder
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + to + "\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", subject) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n")
	b.WriteString("Date: " + time.Now().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("\r\n")
	b.WriteString(body)
	return b.String()
}
