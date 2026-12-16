/*
 * kofexaminer_log.c - where kofexaminer's output goes: the screen, and with --log or --slog a log file too.
 *
 * WHY (owner, 2026-12-16): "print ra màn hình có thể giới hạn", "chức năng ghi log phải ghi full text vào log file", "thêm flag
 * slog không in ra màn hình nhưng có lưu file log ... chỉ áp dụng cho đoạn emu". --log used to replace the screen by the file;
 * now the screen and the file both get the output, the file whole and uncoloured, the screen with each emulator line cut to
 * --width columns. --slog is --log with the emulator's lines kept off the screen (the rest of the report is still shown).
 *
 * HOW. The printers write to stdout as they always did (there are a few hundred of them; none is changed). With a log, stdout
 * is a pipe and one thread reads it and writes each line to the two places, so the order of the lines is the order they were
 * printed. An emulator line is marked by KEX_EMU_MARK as its first byte (kex_emu_line): the thread cuts it for the screen, or
 * leaves it off with --slog, and writes it whole to the file. Colour is the screen's: the file gets the text with every escape
 * sequence taken out. Without a log there is no thread: an emulator line is cut and printed directly, by the same cut.
 * The thread is joined at exit (atexit), after stdout is flushed and the pipe closed, so nothing printed is lost.
 */
#define _GNU_SOURCE
#include "kofexaminer_private.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#define kex_pipe(f) _pipe((f), 65536, _O_BINARY)
#define kex_dup     _dup
#define kex_dup2    _dup2
#define kex_close   _close
#define kex_read    _read
#define kex_write   _write
#else
#include <unistd.h>
#define kex_pipe(f) pipe(f)
#define kex_dup     dup
#define kex_dup2    dup2
#define kex_close   close
#define kex_read    read
#define kex_write   write
#endif

#define KEX_EMU_MARK '\x1e'

unsigned kex_g_width = KEX_WIDTH_DEFAULT;

/* The tee: one per process, set by kex_log_open and read by its thread. */
static struct {
	int on, slog;
	int screen;                     /* the descriptor that was stdout */
	int rd;                         /* the pipe's read end */
	FILE *file;
	pthread_t th;
} kex_tee;

static void write_all(int fd, const char *s, size_t n)
{
	while (n) {
		const int k = (int)kex_write(fd, s, (unsigned)(n > 65536u ? 65536u : n));

		if (k <= 0)
			return;
		s += k;
		n -= (size_t)k;
	}
}

/* An escape sequence at s (ESC '[' parameters, a final letter): its length, 0 when s is not one. */
static size_t esc_len(const char *s, size_t n)
{
	size_t i;

	if (n < 2u || s[0] != '\033' || s[1] != '[')
		return 0;
	for (i = 2; i < n; i++)
		if ((s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z'))
			return i + 1u;
	return n;
}

/* One line to the screen, at most `width` visible characters (0: all): a longer one ends in "..." and the colour is reset. */
static void screen_cut(int fd, const char *s, size_t n, unsigned width)
{
	size_t i = 0, vis = 0, k;

	if (width) {
		for (k = 0; k < n; ) {          /* is the line longer than the width? */
			const size_t e = esc_len(s + k, n - k);

			if (e) {
				k += e;
				continue;
			}
			vis++;
			k++;
		}
	}
	if (!width || vis <= width) {
		write_all(fd, s, n);
		write_all(fd, "\n", 1u);
		return;
	}
	for (vis = 0; i < n && vis + 3u < width; ) {
		const size_t e = esc_len(s + i, n - i);

		if (e) {
			i += e;
			continue;
		}
		vis++;
		i++;
	}
	write_all(fd, s, i);
	write_all(fd, kex_C_OFF, strlen(kex_C_OFF));
	write_all(fd, kex_C_DIM, strlen(kex_C_DIM));
	write_all(fd, "...", 3u);
	write_all(fd, kex_C_OFF, strlen(kex_C_OFF));
	write_all(fd, "\n", 1u);
}

/* One line to the log: the text with its escape sequences taken out. */
static void file_line(const char *s, size_t n)
{
	size_t i = 0, from = 0;

	while (i < n) {
		const size_t e = esc_len(s + i, n - i);

		if (!e) {
			i++;
			continue;
		}
		fwrite(s + from, 1, i - from, kex_tee.file);
		i += e;
		from = i;
	}
	fwrite(s + from, 1, n - from, kex_tee.file);
}

/* A line read from the pipe (`nl`: it ended in a newline; 0 only for what was left at the end). */
static void tee_line(const char *s, size_t n, int nl)
{
	const int emu = n && s[0] == KEX_EMU_MARK;

	if (emu) {
		s++;
		n--;
		if (!kex_tee.slog)
			screen_cut(kex_tee.screen, s, n, kex_g_width);
	} else {
		write_all(kex_tee.screen, s, n);
		if (nl)
			write_all(kex_tee.screen, "\n", 1u);
	}
	file_line(s, n);
	if (nl || emu)
		fputc('\n', kex_tee.file);
}

static void *tee_run(void *u)
{
	char *line = NULL;
	size_t n = 0, cap = 0;
	char b[65536];
	int k;

	(void)u;
	while ((k = (int)kex_read(kex_tee.rd, b, sizeof b)) > 0) {
		int i;

		for (i = 0; i < k; i++) {
			if (b[i] == '\n') {
				tee_line(line ? line : "", n, 1);
				n = 0;
				continue;
			}
			if (n + 1u > cap) {
				const size_t nc = cap ? cap * 2u : 4096u;
				char *nl = realloc(line, nc);

				if (!nl) {              /* no room for a longer line: what is held goes out as it is */
					tee_line(line ? line : "", n, 0);
					n = 0;
					if (!cap) {     /* nothing held, nowhere to hold: the byte goes out alone */
						tee_line(b + i, 1u, 0);
						continue;
					}
				} else {
					line = nl;
					cap = nc;
				}
			}
			line[n++] = b[i];
		}
	}
	if (n)
		tee_line(line, n, 0);
	free(line);
	fflush(kex_tee.file);
	return NULL;
}

/* At exit: stdout flushed and its pipe closed (the thread reads to the end), the thread joined, the file closed. */
static void tee_close(void)
{
	if (!kex_tee.on)
		return;
	fflush(stdout);
	(void)kex_dup2(kex_tee.screen, 1);          /* the pipe's write end is closed by this: the thread sees its end */
	pthread_join(kex_tee.th, NULL);
	kex_close(kex_tee.rd);
	fclose(kex_tee.file);
	kex_tee.on = 0;
}

int kex_log_open(const char *path, int slog)
{
	int fd[2];

	if (!(kex_tee.file = fopen(path, "w")))
		return 0;
	fflush(stdout);
	if (kex_pipe(fd) != 0 || (kex_tee.screen = kex_dup(1)) < 0 || kex_dup2(fd[1], 1) < 0) {
		fclose(kex_tee.file);
		return 0;
	}
	kex_close(fd[1]);
	kex_tee.rd = fd[0];
	kex_tee.slog = slog;
	if (pthread_create(&kex_tee.th, NULL, tee_run, NULL) != 0) {
		(void)kex_dup2(kex_tee.screen, 1);
		kex_close(fd[0]);
		fclose(kex_tee.file);
		return 0;
	}
	kex_tee.on = 1;
	atexit(tee_close);
	return 1;
}

/* An emulator line, whole (`s`, `n` bytes, colour included): marked for the tee, or cut for the screen when there is none. */
void kex_emu_line(const char *s, size_t n)
{
	if (kex_tee.on) {
		putchar(KEX_EMU_MARK);
		fwrite(s, 1, n, stdout);
		putchar('\n');
		return;
	}
	fflush(stdout);
	screen_cut(1, s, n, kex_g_width);
}
