/* SPDX-License-Identifier: LGPL-3.0-only */
#include <r_core.h>
#include <r_version.h>
#include <stddef.h>

// pdc follows cmd.pdc from radare2 #27362 on, under ABI 176; no release holds it yet (ROADMAP D746).
#if R2_ABIVERSION < 176
#error "the r2sleigh plugin needs radare2 master (R2_ABIVERSION 176 or later)"
#endif

typedef struct r2s_host_session_t R2sSession;

typedef struct {
	R2sSession *engine;
	RThreadLock *lock;
} HostSession;

typedef struct {
	uint64_t size;
	uint64_t seek;
	uint64_t entry;
	uint64_t base;
	uint64_t map_start;
	uint64_t map_size;
	void *opaque;
	ptrdiff_t (*read)(void *opaque, uint32_t space, uint64_t address, uint8_t *bytes, size_t count);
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

// ffi.rs asserts the same layout: six u64, seven pointers and four u32, padded only at the end.
#define R2S_CALL_THREADS (6 * 8 + 7 * sizeof (void *) + 3 * 4)
#define R2S_CALL_ALIGN _Alignof (R2sCall)
_Static_assert (offsetof (R2sCall, threads) == R2S_CALL_THREADS, "R2sCall layout");
_Static_assert (sizeof (R2sCall) == (R2S_CALL_THREADS + 4 + R2S_CALL_ALIGN - 1) / R2S_CALL_ALIGN * R2S_CALL_ALIGN, "R2sCall layout");

extern R2sSession *r2s_host_new(void);
extern void r2s_host_free(R2sSession *session);
extern int32_t r2s_host_run(R2sSession *session, R2sCall *call, char **output);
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
	r_config_node_desc (threads, "Workers r2s reads callee bodies on, every core by default (R2S_THREADS)");
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (display_modes); i++) {
		r_config_node_add_option (mode, display_modes[i].name);
	}
	return true;
}

static ptrdiff_t host_read(void *opaque, uint32_t space, uint64_t address, uint8_t *bytes, size_t count) {
	RCore *core = opaque;
	if (count > ST32_MAX) {
		return -1;
	}
	if (!space) {
		return r_io_desc_read_at (core->io->desc, address, bytes, (int)count);
	}
	// The engine interprets loader records against the bytes beneath the overlay.
	bool overlay = core->io->overlay;
	if (space == 2) {
		core->io->overlay = false;
	}
	int read = r_io_nread_at (core->io, address, bytes, (int)count);
	core->io->overlay = overlay;
	return read;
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
	char *identity = r_str_newf ("%d:%d:%u:%s", desc? desc->fd: -1,
		bin? bin->fd: -1, bin? bin->id: 0, desc? desc->uri: "");
	RAnalFunction *function = r_anal_get_fcn_in (core->anal, core->addr, 0);
	R2sCall call = {
		.opaque = core,
		.read = host_read,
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
	r_th_lock_enter (host->lock);
	r_cons_break_push (ctx->cons, NULL, NULL);
	int status = r2s_host_run (host->engine, &call, &output);
	r_cons_break_pop (ctx->cons);
	r_th_lock_leave (host->lock);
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
	if (!host->lock) {
		free (host);
		unconfigure (session->core->config);
		return false;
	}
	host->engine = r2s_host_new ();
	session->data = host;
	if (!r_cmd_register (session->core->rcmd, "pd:s", direct, session)) {
		r2s_host_free (host->engine);
		r_th_lock_free (host->lock);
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
	r2s_host_free (host->engine);
	r_th_lock_free (host->lock);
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
