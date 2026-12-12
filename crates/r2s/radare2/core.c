/* SPDX-License-Identifier: LGPL-3.0-only */
#include <r_core.h>
#include <r_version.h>
#include <stddef.h>

// pdc follows cmd.pdc from radare2 #27362 on, under ABI 176; no release holds it yet (ROADMAP D746).
#if R2_ABIVERSION < 176
#error "the r2sleigh plugin needs radare2 master (R2_ABIVERSION 176 or later)"
#endif

typedef struct r2s_host_session_t R2sSession;

// The most write ranges kept between calls; past it they are made one range covering them all.
#define WRITTEN_MOST 4096

typedef struct {
	R2sSession *engine;
	RThreadLock *lock;
	// Descriptor offsets radare2 wrote at since the last call, as [offset, size] pairs.
	RThreadLock *written_lock;
	ut64 *written;
	size_t written_count;
} HostSession;

// One of radare2's maps over a range: fd -1 where it maps nothing. A map radare2 makes anew, as a
// reopen does, has a timestamp of its own; zero is 1 over a null:// descriptor (radare2's zero fill).
typedef struct {
	uint64_t at;
	uint64_t size;
	uint64_t offset;
	int64_t fd;
	uint64_t map;
	uint64_t zero;
} R2sPiece;

typedef struct {
	uint64_t size;
	uint64_t seek;
	uint64_t entry;
	uint64_t base;
	uint64_t map_start;
	uint64_t map_size;
	uint64_t written_count;
	uint64_t cached_count;
	int64_t fd;
	const uint64_t *written;
	const uint64_t *cached;
	void *opaque;
	ptrdiff_t (*read)(void *opaque, uint32_t space, uint64_t address, uint8_t *bytes, size_t count);
	ptrdiff_t (*pieces)(void *opaque, uint64_t address, uint64_t size, R2sPiece *out, size_t cap);
	const void *breaking;
	bool (*breaked)(const void *breaking);
	const char *identity;
	const char *arch;
	const char *mode;
	uint32_t bits;
	uint32_t flags;
	uint32_t count;
	uint32_t threads;
} R2sCall;

// ffi.rs asserts the same layout: nine 64-bit integers, ten pointers and four u32, padded only at the end.
#define R2S_CALL_THREADS (9 * 8 + 10 * sizeof (void *) + 3 * 4)
#define R2S_CALL_ALIGN _Alignof (R2sCall)
_Static_assert (offsetof (R2sCall, threads) == R2S_CALL_THREADS, "R2sCall layout");
_Static_assert (sizeof (R2sCall) == (R2S_CALL_THREADS + 4 + R2S_CALL_ALIGN - 1) / R2S_CALL_ALIGN * R2S_CALL_ALIGN, "R2sCall layout");
_Static_assert (sizeof (R2sPiece) == 48, "R2sPiece layout");

extern R2sSession *r2s_host_new(void);
extern void r2s_host_free(R2sSession *session);
extern int32_t r2s_host_run(R2sSession *session, R2sCall *call, char **output, char **aside);
extern void r2s_host_str_free(char *output);
extern char *r2s_host_default_threads(uint32_t *width);
extern const char R2S_HOST_VERSION[];
extern const uint32_t R2S_HOST_THREADS_MOST;
// R2sCall.flags: ffi.rs owns each bit and tests its decoding.
extern const uint32_t R2S_CALL_BIG_ENDIAN, R2S_CALL_VIRTUAL_IO, R2S_CALL_RAW_MAP,
	R2S_CALL_PERMISSIONS_SHIFT, R2S_CALL_BIN_CACHE, R2S_CALL_DEBUGGING, R2S_CALL_MASKED,
	R2S_CALL_WORD_ADDRESSED;

typedef struct {
	const char *name;
	const char *suffix;
} DisplayMode;

static const DisplayMode display_modes[] = {
	{ "plain", "" },
	{ "offsets", "o" },
	{ "assembly", "a" },
	{ "helpers", "c" },
};

static const char *display_suffix(const char *name) {
	size_t i;
	for (i = 0; name && i < R_ARRAY_SIZE (display_modes); i++) {
		if (!strcmp (name, display_modes[i].name)) {
			return display_modes[i].suffix;
		}
	}
	return NULL;
}

static bool mode_config(void *user, void *data) {
	RCore *core = user;
	RConfigNode *node = data;
	if (!strcmp (node->value, "?")) {
		size_t i;
		for (i = 0; i < R_ARRAY_SIZE (display_modes); i++) {
			r_cons_println (core->cons, display_modes[i].name);
		}
		return false;
	}
	if (!display_suffix (node->value)) {
		R_LOG_ERROR ("r2s.mode must be plain, offsets, assembly or helpers");
		return false;
	}
	return true;
}

static bool linear_config(void *user, void *data) {
	(void)user;
	RConfigNode *node = data;
	if (!node->i_value || node->i_value > 32) {
		R_LOG_ERROR ("r2s.linear.count must be between 1 and 32");
		return false;
	}
	return true;
}

static bool threads_config(void *user, void *data) {
	(void)user;
	RConfigNode *node = data;
	if (!node->i_value || node->i_value > R2S_HOST_THREADS_MOST) {
		R_LOG_ERROR ("r2s.threads must be between 1 and %u", R2S_HOST_THREADS_MOST);
		return false;
	}
	return true;
}

static void unconfigure(RConfig *config) {
	if (config) {
		r_config_rm (config, "r2s.mode");
		r_config_rm (config, "r2s.linear.count");
		r_config_rm (config, "r2s.threads");
	}
}

static bool configure(RConfig *config) {
	uint32_t width = 0;
	char *refused = r2s_host_default_threads (&width);
	if (refused) {
		R_LOG_ERROR ("%s", refused);
		r2s_host_str_free (refused);
		return false;
	}
	bool locked = config->lock;
	r_config_lock (config, false);
	RConfigNode *mode = r_config_set_cb (config, "r2s.mode", "plain", mode_config);
	RConfigNode *linear = r_config_set_i_cb (config, "r2s.linear.count", 3, linear_config);
	RConfigNode *threads = r_config_set_i_cb (config, "r2s.threads", width, threads_config);
	r_config_lock (config, locked);
	if (!mode || !linear || !threads) {
		unconfigure (config);
		return false;
	}
	r_config_node_desc (mode, "r2s default decompiler display mode");
	r_config_node_desc (linear, "Number of functions shown by r2s linear decompilation");
	r_config_node_desc (threads, "Workers r2s reads callee bodies on, every core up to a measured cap by default (R2S_THREADS)");
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (display_modes); i++) {
		r_config_node_add_option (mode, display_modes[i].name);
	}
	return true;
}

typedef bool (*PieceVisit)(void *user, ut64 at, ut64 size, const RIOMap *map);

// radare2's maps over size bytes at address in order, a gap as fd -1; its relocation overlay lies
// over them, and is read by none (doc/adr-radare2-host.md).
static bool visit_pieces(RIO *io, ut64 address, ut64 size, PieceVisit visit, void *user) {
	if (!size) {
		return true;
	}
	if (size - 1 > UT64_MAX - address) {
		return false;
	}
	if (!io->va) {
		RIOMap physical = { .fd = io->desc? io->desc->fd: -1, .itv = { address, size }, .delta = address };
		return visit (user, address, size, io->desc? &physical: NULL);
	}
	RVecRIORegion *regions = r_io_bank_get_regions (io, io->bank, (RInterval){ address, size });
	if (!regions) {
		return false;
	}
	const ut64 last = address + (size - 1);
	ut64 at = address;
	bool ok = true;
	bool done = false;
	RIORegion *region;
	R_VEC_FOREACH (regions, region) {
		ut64 from = R_MAX (r_itv_begin (region->itv), at);
		ut64 to = R_MIN (r_itv_begin (region->itv) + (region->itv.size - 1), last);
		if (!ok || done || to < from) {
			continue;
		}
		if (from > at) {
			ok = visit (user, at, from - at, NULL);
		}
		RIOMap *map = r_io_bank_get_map_at (io, io->bank, from);
		ok = ok && map && visit (user, from, to - from + 1, map);
		done = to == last;
		at = to + 1;
	}
	if (ok && !done) {
		ok = visit (user, at, last - at + 1, NULL);
	}
	RVecRIORegion_free (regions);
	return ok;
}

typedef struct {
	RIO *io;
	R2sPiece *out;
	size_t cap;
	size_t count;
} Pieces;

// Whether the map's descriptor is radare2's null plugin, which reads zeros and drops every write.
static bool zero_filled(RIO *io, const RIOMap *map) {
	RIODesc *desc = r_io_desc_get (io, map->fd);
	return desc && desc->plugin && !strcmp (desc->plugin->meta.name, "null");
}

static bool listed(void *user, ut64 at, ut64 size, const RIOMap *map) {
	Pieces *pieces = user;
	if (pieces->count < pieces->cap) {
		pieces->out[pieces->count] = map
			? (R2sPiece){ at, size, at - r_io_map_from (map) + map->delta, map->fd, map->ts, zero_filled (pieces->io, map) }
			: (R2sPiece){ at, size, 0, -1, 0, 0 };
	}
	pieces->count++;
	return true;
}

// Every piece of the range; more than cap are counted, so the caller asks again with room.
static ptrdiff_t host_pieces(void *opaque, uint64_t address, uint64_t size, R2sPiece *out, size_t cap) {
	RCore *core = opaque;
	Pieces pieces = { core->io, out, cap, 0 };
	return visit_pieces (core->io, address, size, listed, &pieces)? (ptrdiff_t)pieces.count: -1;
}

typedef struct {
	RIO *io;
	ut8 *bytes;
	ut64 start;
} Reading;

static bool read_piece(void *user, ut64 at, ut64 size, const RIOMap *map) {
	Reading *reading = user;
	const ut64 offset = map? at - r_io_map_from (map) + map->delta: 0;
	return map && r_io_fd_read_at (reading->io, map->fd, offset, reading->bytes + (at - reading->start), (int)size) == (int)size;
}

// Space 0 is the descriptor's own bytes; space 1 radare2's maps with its cache over them, as
// r_io_read_at layers it, beneath its relocation overlay.
static ptrdiff_t host_read(void *opaque, uint32_t space, uint64_t address, uint8_t *bytes, size_t count) {
	RCore *core = opaque;
	if (count > ST32_MAX) {
		return -1;
	}
	if (!space) {
		return core->io->desc? r_io_desc_read_at (core->io->desc, address, bytes, (int)count): -1;
	}
	Reading reading = { core->io, bytes, address };
	if (!visit_pieces (core->io, address, count, read_piece, &reading)) {
		return -1;
	}
	if (count && (core->io->cache.mode & R_PERM_R)) {
		(void)r_io_cache_read_at (core->io, address, bytes, (int)count);
	}
	return (ptrdiff_t)count;
}

// radare2 wrote a descriptor at an offset; the event does not say which descriptor.
static void io_written(REvent *ev, int type, void *user, void *data) {
	(void)ev;
	(void)type;
	HostSession *host = user;
	const REventIOWrite *write = data;
	if (!write || write->len < 1) {
		return;
	}
	const ut64 from = write->addr, to = write->addr + (ut64)write->len;
	r_th_lock_enter (host->written_lock);
	size_t n = host->written_count;
	if (n && host->written[2 * n - 2] <= to && from <= host->written[2 * n - 2] + host->written[2 * n - 1]) {
		const ut64 start = R_MIN (host->written[2 * n - 2], from);
		const ut64 end = R_MAX (host->written[2 * n - 2] + host->written[2 * n - 1], to);
		host->written[2 * n - 2] = start;
		host->written[2 * n - 1] = end - start;
	} else if (n == WRITTEN_MOST) {
		size_t i;
		ut64 start = from, end = to;
		for (i = 0; i < n; i++) {
			start = R_MIN (start, host->written[2 * i]);
			end = R_MAX (end, host->written[2 * i] + host->written[2 * i + 1]);
		}
		host->written[0] = start;
		host->written[1] = end - start;
		host->written_count = 1;
	} else {
		if (!host->written) {
			host->written = R_NEWS (ut64, 2 * WRITTEN_MOST);
		}
		if (host->written) {
			host->written[2 * n] = from;
			host->written[2 * n + 1] = to - from;
			host->written_count = n + 1;
		}
	}
	r_th_lock_leave (host->written_lock);
}

// Every range radare2's I/O cache holds a write at, as [address, size] pairs.
static ut64 *cached_ranges(RIO *io, ut64 *count) {
	RListIter *iter;
	RIOCacheLayer *layer;
	size_t total = 0;
	*count = 0;
	r_list_foreach (io->cache.layers, iter, layer) {
		total += layer->vec? RVecRIOCacheItemPtr_length (layer->vec): 0;
	}
	ut64 *pairs = total? R_NEWS (ut64, 2 * total): NULL;
	if (!pairs) {
		return NULL;
	}
	r_list_foreach (io->cache.layers, iter, layer) {
		RIOCacheItem **item;
		if (!layer->vec) {
			continue;
		}
		R_VEC_FOREACH (layer->vec, item) {
			pairs[2 * *count] = (*item)->itv.addr;
			pairs[2 * *count + 1] = (*item)->itv.size;
			(*count)++;
		}
	}
	return pairs;
}

// radare2's break channel: its ^C handler and iaito's cancel set it from other threads.
static bool host_breaked(const void *context) {
	return ((volatile const RConsContext *)context)->breaked;
}

static RCmdResult decompile(RCmdContext *ctx, RStrs suffix, size_t arg) {
	RCorePluginSession *session = ctx->handler_user;
	HostSession *host = session->data;
	RCore *core = session->core;
	char *mode = r_str_ndup (suffix.a, r_strs_len (suffix));
	if (!mode) {
		return (RCmdResult) { .status = 1 };
	}
	if (r_cmdctx_argc (ctx) > arg && (strcmp (mode, "l") || r_cmdctx_argc (ctx) != arg + 1)) {
		R_LOG_ERROR ("See r2s?");
		free (mode);
		return (RCmdResult) { .status = 1 };
	}
	const char *requested = mode;
	if (!*mode) {
		const char *configured = display_suffix (r_config_get (core->config, "r2s.mode"));
		if (configured) {
			requested = configured;
		}
	}
	ut64 count = 0;
	if (!r_cmdctx_num (ctx, arg, core->num, &count)
			|| (r_cmdctx_argc (ctx) > arg && (!count || count > 32))) {
		R_LOG_ERROR ("Linear decompilation takes a count from 1 through 32");
		free (mode);
		return (RCmdResult) { .status = 1 };
	}
	if (!count && !strcmp (mode, "l")) {
		count = r_config_get_i (core->config, "r2s.linear.count");
	}
	RIODesc *desc = core->io->desc;
	RBinFile *bin = r_bin_cur (core->bin);
	RIOMap *map = core->io->va? r_io_map_get_at (core->io, core->addr): NULL;
	const char *format = bin && bin->bo && bin->bo->plugin? bin->bo->plugin->meta.name: NULL;
	bool raw = !format || bin->fd != (desc? desc->fd: -1)
		|| R_STR_CMP_ANY (format, "any", "null");
	ut64 size = desc? r_io_desc_size (desc): 0;
	// A reopen keeps the fd, its maps and the bin's id, but opens its descriptor before closing the old.
	char *identity = r_str_newf ("%d:%d:%u:%p:%s", desc? desc->fd: -1,
		bin? bin->fd: -1, bin? bin->id: 0, (void *)desc, desc? desc->uri: "");
	RAnalFunction *function = r_anal_get_fcn_in (core->anal, core->addr, 0);
	r_th_lock_enter (host->lock);
	// What radare2 wrote goes to this call, which hands it to the engine whatever it answers.
	r_th_lock_enter (host->written_lock);
	ut64 *written = host->written;
	ut64 written_count = host->written_count;
	host->written = NULL;
	host->written_count = 0;
	r_th_lock_leave (host->written_lock);
	ut64 cached_count = 0;
	ut64 *cached = cached_ranges (core->io, &cached_count);
	R2sCall call = {
		.written = written,
		.written_count = written? written_count: 0,
		.cached = cached,
		.cached_count = cached? cached_count: 0,
		.fd = desc? desc->fd: -1,
		.opaque = core,
		.read = host_read,
		.pieces = host_pieces,
		.breaking = ctx->cons->context,
		.breaked = host_breaked,
		.identity = identity,
		.arch = r_config_get (core->config, "asm.arch"),
		.mode = requested,
		.size = size,
		.seek = core->addr,
		.entry = function? function->addr: UT64_MAX,
		.base = bin? r_bin_get_baddr (core->bin): 0,
		.map_start = map? map->itv.addr: 0,
		.map_size = core->io->va? (map? map->itv.size: 0): size,
		.bits = r_config_get_i (core->config, "asm.bits"),
		.flags = (R_ARCH_CONFIG_IS_BIG_ENDIAN (core->rasm->config)? R2S_CALL_BIG_ENDIAN: 0)
			| (core->io->va? R2S_CALL_VIRTUAL_IO: 0) | (raw? R2S_CALL_RAW_MAP: 0)
			| (((map? map->perm: R_PERM_RX) & R_PERM_RWX) << R2S_CALL_PERMISSIONS_SHIFT)
			| (r_config_get_b (core->config, "bin.cache")? R2S_CALL_BIN_CACHE: 0)
			// r2s refuses these views itself, so a JSON request still answers its document.
			| (r_config_get_b (core->config, "cfg.debug")? R2S_CALL_DEBUGGING: 0)
			| (core->io->mask? R2S_CALL_MASKED: 0)
			| (core->io->addrbytes != 1? R2S_CALL_WORD_ADDRESSED: 0),
		.count = count,
		.threads = (uint32_t)r_config_get_i (core->config, "r2s.threads"),
	};
	char *output = NULL;
	char *aside = NULL;
	r_cons_break_push (ctx->cons, NULL, NULL);
	int status = r2s_host_run (host->engine, &call, &output, &aside);
	r_cons_break_pop (ctx->cons);
	r_th_lock_leave (host->lock);
	free (written);
	free (cached);
	if (output) {
		if (status) {
			R_LOG_ERROR ("%s", output);
		} else {
			r_cons_print (ctx->cons, output);
			size_t len = strlen (output);
			if (len && output[len - 1] != '\n') {
				r_cons_newline (ctx->cons);
			}
			if (r_str_endswith (mode, "?")) {
				r_cons_println (ctx->cons, "Settings: e r2s.mode=?, e r2s.linear.count and e r2s.threads");
			}
		}
		r2s_host_str_free (output);
	}
	// What a document says in `errors`, every other answer says in radare2's log, after it, one
	// note per line (`r2s_host_run`). Read in place: Rust frees the string by its length.
	for (const char *note = aside; note && *note;) {
		const char *end = strchr (note, '\n');
		int len = end? (int)(end - note): (int)strlen (note);
		R_LOG_WARN ("%.*s", len, note);
		note += len + (end? 1: 0);
	}
	r2s_host_str_free (aside);
	free (identity);
	free (mode);
	return (RCmdResult) { .status = status };
}

static RCmdResult direct(RCmdContext *ctx) {
	return decompile (ctx, ctx->subcmd, 0);
}

static RCmdResult shell(RCmdContext *ctx) {
	RStrs verb = r_cmdctx_arg (ctx, 0);
	if (!verb.a || r_cmdctx_help (ctx)) {
		return decompile (ctx, r_strs_from ("?"), r_cmdctx_argc (ctx));
	}
	if (r_strs_len (verb) >= 3 && (!strncmp (verb.a, "pdc", 3) || !strncmp (verb.a, "pdd", 3))) {
		return decompile (ctx, r_strs_new (verb.a + 3, verb.b), 1);
	}
	if (r_strs_len (verb) == 4 && !strncmp (verb.a, "pdil", 4)) {
		return decompile (ctx, r_strs_from ("il"), 1);
	}
	R_LOG_ERROR ("Unknown r2s verb. See r2s?");
	return (RCmdResult) { .status = 1 };
}

static bool init(RCorePluginSession *session) {
	if (!configure (session->core->config)) {
		return false;
	}
	HostSession *host = R_NEW0 (HostSession);
	host->lock = r_th_lock_new (false);
	host->written_lock = r_th_lock_new (false);
	if (!host->lock || !host->written_lock) {
		r_th_lock_free (host->lock);
		r_th_lock_free (host->written_lock);
		free (host);
		unconfigure (session->core->config);
		return false;
	}
	host->engine = r2s_host_new ();
	session->data = host;
	if (!r_event_hook (session->core->io->event, R_EVENT_IO_WRITE, io_written, host)
			|| !r_cmd_register (session->core->rcmd, "pd:s", direct, session)) {
		r_event_unhook (session->core->io->event, R_EVENT_IO_WRITE, io_written);
		r2s_host_free (host->engine);
		r_th_lock_free (host->lock);
		r_th_lock_free (host->written_lock);
		free (host);
		session->data = NULL;
		unconfigure (session->core->config);
		return false;
	}
	return true;
}

static bool fini(RCorePluginSession *session) {
	if (!r_cmd_unregister (session->core->rcmd, "pd:s")) {
		return false;
	}
	HostSession *host = session->data;
	r_event_unhook (session->core->io->event, R_EVENT_IO_WRITE, io_written);
	r2s_host_free (host->engine);
	r_th_lock_free (host->lock);
	r_th_lock_free (host->written_lock);
	free (host->written);
	free (host);
	unconfigure (session->core->config);
	return true;
}

RCorePlugin r_core_plugin_r2s = {
	.meta = {
		.name = "r2sleigh",
		.desc = "Sleigh-native decompiler (pd:s, r2s pdc)",
		.version = (char *)R2S_HOST_VERSION,
		.license = "LGPL-3.0-only",
	},
	.init = init,
	.fini = fini,
	.command = "r2s",
	.call_ctx = shell,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_CORE,
	.data = &r_core_plugin_r2s,
	.version = R2_VERSION,
	.pkgname = "r2sleigh",
	.abiversion = R2_ABIVERSION,
};
#endif
