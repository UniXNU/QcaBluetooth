/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Host ASan/UBSan test for freestanding BLE RPA ah(IRK, prand) synthesis
 * (FIPS-197 & Bluetooth Core Spec v5.4 Vol 3 Part H Appendix D.7 vectors),
 * 6-slot LE Extended Advertising / Apple Continuity tracking, 0x2027 Local_IRK
 * learning, 0x2029 privacy zeroization, and H4 streaming reassembly. */
#include "qbt_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
#define CHECK(cond)                                                               \
  do {                                                                            \
    g_checks++;                                                                   \
    if (!(cond)) {                                                                \
      fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);             \
      exit(1);                                                                    \
    }                                                                             \
  } while (0)

struct MockUart {
  uint64_t time_ns;
  uint8_t tx_buf[8192];
  size_t tx_len;
  uint8_t rx_buf[4096];
  size_t rx_len;
  unsigned trace_calls;
  uint16_t last_traced_opcode;
};

static void *m_alloc(void *ctx, size_t n) { (void)ctx; return calloc(1, n); }
static void m_free(void *ctx, void *p, size_t n) { (void)ctx; (void)n; free(p); }
static uint64_t m_now(void *ctx) { return ((struct MockUart *)ctx)->time_ns; }
static size_t m_uart_write(void *ctx, const uint8_t *p, size_t n) {
  struct MockUart *u = (struct MockUart *)ctx;
  if (u->tx_len + n > sizeof(u->tx_buf)) return 0;
  memcpy(u->tx_buf + u->tx_len, p, n);
  u->tx_len += n;
  return n;
}
static bool m_uart_drained(void *ctx) { (void)ctx; return true; }
static int m_uart_speed(void *ctx, uint32_t b) { (void)ctx; (void)b; return 0; }
static int m_uart_flow(void *ctx, bool en) { (void)ctx; (void)en; return 0; }
static int m_clock(void *ctx, bool en) { (void)ctx; (void)en; return 0; }
static void m_pump(void *ctx) { (void)ctx; }
static void m_wait(void *ctx, uint64_t t) { ((struct MockUart *)ctx)->time_ns = t; }
static size_t m_receive(void *ctx, const uint8_t *p, size_t n) {
  struct MockUart *u = (struct MockUart *)ctx;
  if (u->rx_len + n > sizeof(u->rx_buf)) return 0;
  memcpy(u->rx_buf + u->rx_len, p, n);
  u->rx_len += n;
  return n;
}
static int m_fw_get(void *ctx, const char *name, const uint8_t **d, size_t *s) {
  (void)ctx; (void)name; (void)d; (void)s; return -ENOENT;
}
static void m_fw_put(void *ctx, const uint8_t *d, size_t s) { (void)ctx; (void)d; (void)s; }
static void m_trace(void *ctx, bool tx, uint8_t type, const uint8_t *bytes, size_t len) {
  struct MockUart *u = (struct MockUart *)ctx;
  u->trace_calls++;
  if (tx && type == 1u && len >= 2u) {
    u->last_traced_opcode = (uint16_t)(bytes[0] | ((uint16_t)bytes[1] << 8));
  }
}

static void test_fips197_and_bt_core_spec_vectors(void) {
  /* 1. FIPS-197 Appendix B AES-128 official vector */
  static const uint8_t kFipsBKey[16] = {
    0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
  };
  static const uint8_t kFipsBPt[16] = {
    0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
  };
  static const uint8_t kFipsBCt[16] = {
    0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32
  };
  uint8_t out[16];
  qbt_aes128_encrypt_be(kFipsBKey, kFipsBPt, out);
  CHECK(memcmp(out, kFipsBCt, 16) == 0);

  /* 2. FIPS-197 Appendix C.1 AES-128 official vector */
  static const uint8_t kFipsCKey[16] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
  };
  static const uint8_t kFipsCPt[16] = {
    0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
  };
  static const uint8_t kFipsCCt[16] = {
    0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
  };
  qbt_aes128_encrypt_be(kFipsCKey, kFipsCPt, out);
  CHECK(memcmp(out, kFipsCCt, 16) == 0);

  /* 3. Bluetooth Core Spec Vol 3 Part H Appendix D.7 ah(k, r) official vector:
   * IRK (MSO->LSO): ec 02 34 a3 57 c8 ad 05 34 10 10 a6 0a 39 7d 9b
   * prand (MSO->LSO): 70 81 94 -> ah(IRK, prand) = 0d fb aa
   * Full RPA (MSO->LSO): 70:81:94:0d:fb:aa
   * HCI wire (LSO->MSO): aa fb 0d 94 81 70 */
  static const uint8_t kSpecIrkBe[16] = {
    0xec,0x02,0x34,0xa3,0x57,0xc8,0xad,0x05,0x34,0x10,0x10,0xa6,0x0a,0x39,0x7d,0x9b
  };
  static const uint8_t kSpecPrandBe[3] = { 0x70, 0x81, 0x94 };
  uint8_t hash_be[3] = { 0, 0, 0 };
  qbt_rpa_ah_be(kSpecIrkBe, kSpecPrandBe, hash_be);
  CHECK(hash_be[0] == 0x0du && hash_be[1] == 0xfbu && hash_be[2] == 0xaau);

  uint8_t irk_le[16];
  for (unsigned i = 0; i < 16; ++i) irk_le[i] = kSpecIrkBe[15 - i];
  uint8_t addr_le[6] = { 0 };
  CHECK(qbt_rpa_generate_le(irk_le, 0x708194u, addr_le));
  static const uint8_t kExpectedAddrLe[6] = { 0xaa, 0xfb, 0x0d, 0x94, 0x81, 0x70 };
  CHECK(memcmp(addr_le, kExpectedAddrLe, 6) == 0);
  CHECK(qbt_rpa_classify_le(addr_le) == QBT_RAND_ADDR_RPA);
  CHECK(qbt_rpa_resolve_le(irk_le, addr_le));

  /* Single-bit tamper on hash, prand, or IRK must fail resolution. */
  for (unsigned b = 0; b < 6; ++b) {
    uint8_t bad[6];
    memcpy(bad, addr_le, 6);
    bad[b] ^= 0x01u;
    CHECK(!qbt_rpa_resolve_le(irk_le, bad));
  }
  uint8_t wrong_irk[16];
  memcpy(wrong_irk, irk_le, 16);
  wrong_irk[0] ^= 0x80u;
  CHECK(!qbt_rpa_resolve_le(wrong_irk, addr_le));

  uint8_t zero_irk[16] = { 0 };
  CHECK(!qbt_rpa_generate_le(zero_irk, 0x708194u, addr_le));
  CHECK(!qbt_rpa_resolve_le(zero_irk, kExpectedAddrLe));
}

static void test_address_classification_and_prand_bounds(void) {
  const uint8_t all_zero[6] = { 0, 0, 0, 0, 0, 0 };
  const uint8_t nrpa_all_ones[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f };
  const uint8_t valid_nrpa[6] = { 0x12, 0x34, 0x56, 0x78, 0x9a, 0x1b };
  const uint8_t rpa_zero_prand[6] = { 0x12, 0x34, 0x56, 0x00, 0x00, 0x40 };
  const uint8_t rpa_ones_prand[6] = { 0x12, 0x34, 0x56, 0xff, 0xff, 0x7f };
  const uint8_t valid_rpa[6] = { 0x12, 0x34, 0x56, 0x01, 0x00, 0x40 };
  const uint8_t rfu_addr[6] = { 0x12, 0x34, 0x56, 0x78, 0x9a, 0x9b };
  const uint8_t static_zero[6] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0 };
  const uint8_t static_ones[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
  const uint8_t valid_static[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0xd6 };

  CHECK(qbt_rpa_classify_le(NULL) == QBT_RAND_ADDR_INVALID);
  CHECK(qbt_rpa_classify_le(all_zero) == QBT_RAND_ADDR_INVALID);
  CHECK(qbt_rpa_classify_le(nrpa_all_ones) == QBT_RAND_ADDR_INVALID);
  CHECK(qbt_rpa_classify_le(valid_nrpa) == QBT_RAND_ADDR_NRPA);
  CHECK(qbt_rpa_classify_le(rpa_zero_prand) == QBT_RAND_ADDR_INVALID);
  CHECK(qbt_rpa_classify_le(rpa_ones_prand) == QBT_RAND_ADDR_INVALID);
  CHECK(qbt_rpa_classify_le(valid_rpa) == QBT_RAND_ADDR_RPA);
  CHECK(qbt_rpa_classify_le(rfu_addr) == QBT_RAND_ADDR_RESERVED);
  CHECK(qbt_rpa_classify_le(static_zero) == QBT_RAND_ADDR_INVALID);
  CHECK(qbt_rpa_classify_le(static_ones) == QBT_RAND_ADDR_INVALID);
  CHECK(qbt_rpa_classify_le(valid_static) == QBT_RAND_ADDR_STATIC);

  CHECK(qbt_rpa_normalize_prand24(0u) == 0x400001u);
  CHECK(qbt_rpa_normalize_prand24(0xc00000u) == 0x400001u);
  CHECK(qbt_rpa_normalize_prand24(0xffffffffu) == 0x7ffffeu);
  CHECK(qbt_rpa_normalize_prand24(0x00123456u) == 0x523456u);

  uint8_t seed_a[8] = { 0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67 };
  uint8_t seed_b[8] = { 0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x68 };
  uint8_t zero_seed[8] = { 0 };
  uint8_t irk_a[16], irk_a2[16], irk_b[16];
  CHECK(!qbt_rpa_derive_seed_irk_le(zero_seed, sizeof(zero_seed), irk_a));
  CHECK(qbt_rpa_derive_seed_irk_le(seed_a, sizeof(seed_a), irk_a));
  CHECK(qbt_rpa_derive_seed_irk_le(seed_a, sizeof(seed_a), irk_a2));
  CHECK(qbt_rpa_derive_seed_irk_le(seed_b, sizeof(seed_b), irk_b));
  CHECK(memcmp(irk_a, irk_a2, 16) == 0);
  CHECK(memcmp(irk_a, irk_b, 16) != 0);
  CHECK(qbt_rpa_irk_nonzero(irk_a));
}

static void feed_fragmented(struct qbt *q, const uint8_t *pkt, size_t len) {
  size_t off = 0;
  unsigned step = 1;
  while (off < len) {
    size_t chunk = step;
    if (chunk > len - off) chunk = len - off;
    CHECK(qbt_transmit(q, pkt + off, chunk) == 0);
    off += chunk;
    step = (step % 3u) + 1u;
  }
}

static void build_ext_adv_params_h4(uint8_t out[29], uint8_t handle, uint16_t props, uint8_t own_type) {
  memset(out, 0, 29);
  out[0] = 0x01;
  out[1] = 0x36;
  out[2] = 0x20;
  out[3] = 25;
  out[4] = handle;
  out[5] = (uint8_t)(props & 0xffu);
  out[6] = (uint8_t)(props >> 8);
  out[7] = 0xa0; out[8] = 0x00; out[9] = 0x00;   /* min interval 100 ms */
  out[10] = 0xa0; out[11] = 0x00; out[12] = 0x00; /* max interval 100 ms */
  out[13] = 0x07;                                 /* all 3 primary channels */
  out[14] = own_type;
  out[23] = 0x01;                                 /* primary PHY 1M */
  out[25] = 0x01;                                 /* secondary PHY 1M */
}

static void test_six_slot_continuity_rpa_and_h4_streaming(void) {
  struct MockUart u;
  memset(&u, 0, sizeof(u));
  struct qbt_platform ops = {
    &u, m_alloc, m_free, m_now, m_uart_write, m_uart_drained,
    m_uart_speed, m_uart_flow, m_clock, m_pump, m_wait, m_receive,
    m_fw_get, m_fw_put, NULL, m_trace
  };
  struct qbt *q = qbt_create(&ops);
  CHECK(q != NULL);
  q->info.state = 2;
  qbt_set_service(q, true);
  CHECK(qbt_get_rpa_mode(q) == QBT_RPA_AUTO);

  /* Provision a board seed IRK: in QBT_RPA_AUTO it must stay inactive so we never
   * fabricate an unshared RPA before 0x2027 provides bluetoothd's Local_IRK. */
  const uint8_t board_seed[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
  uint8_t seed_irk[16];
  CHECK(qbt_rpa_derive_seed_irk_le(board_seed, sizeof(board_seed), seed_irk));
  CHECK(qbt_set_local_irk(q, seed_irk, true));

  const uint8_t nrpa_cmd0[11] = {
    0x01, 0x35, 0x20, 0x07,
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x16 /* handle 0, NRPA (0x16 >> 6 == 0) */
  };
  feed_fragmented(q, nrpa_cmd0, sizeof(nrpa_cmd0));
  qbt_step(q);
  CHECK(u.tx_len == 11u);
  CHECK(memcmp(u.tx_buf, nrpa_cmd0, 11u) == 0);
  CHECK(q->stats.adv.nrpa_passthrough == 1u);
  CHECK(q->stats.adv.rpa_upgraded == 0u);

  /* Controller rejects speculative pre-creation 0x2035 with 0x42 Unknown Advertising ID. */
  const uint8_t cc_unknown_set[7] = { 0x04, 0x0e, 0x04, 0x01, 0x35, 0x20, 0x42 };
  CHECK(qbt_receive(q, cc_unknown_set, sizeof(cc_unknown_set)) == sizeof(cc_unknown_set));
  CHECK(q->stats.adv.adv_cmd_errors == 1u);
  CHECK(q->stats.adv.last_error_opcode == 0x2035u);
  CHECK(q->stats.adv.last_error_status == 0x42u);
  CHECK(q->stats.adv.configured_sets == 0u);

  /* Opting into QBT_RPA_SEEDED activates the board fallback seed IRK. */
  CHECK(qbt_set_rpa_mode(q, QBT_RPA_SEEDED));
  u.tx_len = 0;
  feed_fragmented(q, nrpa_cmd0, sizeof(nrpa_cmd0));
  qbt_step(q);
  CHECK(u.tx_len == 11u);
  CHECK(qbt_rpa_classify_le(u.tx_buf + 5) == QBT_RAND_ADDR_RPA);
  CHECK(qbt_rpa_resolve_le(seed_irk, u.tx_buf + 5));
  CHECK(q->stats.adv.rpa_upgraded == 1u);
  CHECK(q->stats.adv.irk_source == QBT_IRK_SEEDED);

  /* Switch back to default QBT_RPA_AUTO and feed 0x2027 (LE_Add_Device_To_Resolving_List)
   * carrying bluetoothd's authentic 16-byte Local_IRK. */
  CHECK(qbt_set_rpa_mode(q, QBT_RPA_AUTO));
  uint8_t real_irk_le[16] = {
    0x9b,0x7d,0x39,0x0a,0xa6,0x10,0x10,0x34,0x05,0xad,0xc8,0x57,0xa3,0x34,0x02,0xec
  };
  uint8_t add_rl_h4[43];
  memset(add_rl_h4, 0, sizeof(add_rl_h4));
  add_rl_h4[0] = 0x01;
  add_rl_h4[1] = 0x27;
  add_rl_h4[2] = 0x20;
  add_rl_h4[3] = 39;
  add_rl_h4[4] = 0x00; /* public peer */
  for (unsigned i = 0; i < 6; ++i) add_rl_h4[5 + i] = (uint8_t)(0xa0 + i);
  for (unsigned i = 0; i < 16; ++i) add_rl_h4[11 + i] = (uint8_t)(0x30 + i); /* peer IRK */
  memcpy(add_rl_h4 + 27, real_irk_le, 16); /* Local_IRK at param offset 23 -> H4 offset 27 */

  u.tx_len = 0;
  u.trace_calls = 0;
  feed_fragmented(q, add_rl_h4, sizeof(add_rl_h4));
  qbt_step(q);
  CHECK(u.tx_len == 43u);
  /* Privacy check: 0x2027 contains pairing keys and MUST NEVER be emitted to trace_hci! */
  CHECK(u.trace_calls == 0u);
  CHECK(q->stats.adv.resolving_adds == 1u);
  CHECK(q->stats.adv.irk_learned == 1u);
  CHECK(q->stats.adv.irk_source == QBT_IRK_LEARNED_HCI);

  const uint8_t en_res_h4[5] = { 0x01, 0x2d, 0x20, 0x01, 0x01 };
  feed_fragmented(q, en_res_h4, sizeof(en_res_h4));
  qbt_step(q);
  CHECK(q->stats.adv.addr_resolution_enabled == 1u);

  /* Configure 6 extended advertising sets (matching QBT_ADV_CAPACITY = 6):
   * - Handle 0: connectable (props=0x0013) with already-valid native RPA -> preserved
   * - Handles 1..4: non-connectable Continuity sets (props=0x0010 / 0x0000) with NRPA -> upgraded to RPA
   * - Handle 5: anonymous non-connectable set (props=0x0020) with NRPA -> preserved as NRPA */
  uint8_t native_rpa_le[6];
  CHECK(qbt_rpa_generate_le(real_irk_le, 0x708194u, native_rpa_le));
  uint8_t seen_rpas[4][6];

  for (uint8_t h = 0; h < 6u; ++h) {
    uint16_t props = (h == 0u) ? 0x0013u : (h == 5u) ? 0x0020u : 0x0010u;
    uint8_t params_h4[29];
    build_ext_adv_params_h4(params_h4, h, props, 0x01u);
    u.tx_len = 0;
    feed_fragmented(q, params_h4, sizeof(params_h4));
    qbt_step(q);
    CHECK(u.tx_len == 29u);

    uint8_t addr_h4[11] = { 0x01, 0x35, 0x20, 0x07, h, 0, 0, 0, 0, 0, 0 };
    if (h == 0u) {
      memcpy(addr_h4 + 5, native_rpa_le, 6);
    } else {
      /* NRPA (top 2 bits == 0b00) as sent by bluetoothd when secondary IRK == 0 */
      addr_h4[5] = (uint8_t)(0x10u + h);
      addr_h4[6] = (uint8_t)(0x20u + h);
      addr_h4[7] = (uint8_t)(0x30u + h);
      addr_h4[8] = (uint8_t)(0x40u + h);
      addr_h4[9] = (uint8_t)(0x50u + h);
      addr_h4[10] = (uint8_t)(0x05u + h);
    }
    u.time_ns += 1000000ULL;
    u.tx_len = 0;
    feed_fragmented(q, addr_h4, sizeof(addr_h4));
    qbt_step(q);
    CHECK(u.tx_len == 11u);

    if (h == 0u) {
      CHECK(memcmp(u.tx_buf + 5, native_rpa_le, 6) == 0);
    } else if (h == 5u) {
      /* Anonymous set keeps its NRPA */
      CHECK(memcmp(u.tx_buf + 5, addr_h4 + 5, 6) == 0);
    } else {
      CHECK(qbt_rpa_classify_le(u.tx_buf + 5) == QBT_RAND_ADDR_RPA);
      CHECK(qbt_rpa_resolve_le(real_irk_le, u.tx_buf + 5));
      memcpy(seen_rpas[h - 1u], u.tx_buf + 5, 6);
      for (uint8_t prev = 0; prev < h - 1u; ++prev) {
        CHECK(memcmp(seen_rpas[prev], seen_rpas[h - 1u], 6) != 0);
      }
    }

    /* Attach Apple Continuity Manufacturer Data (0xFF 0x4C 0x00, Nearby/AirDrop/Handoff) on handles 1..4 */
    if (h >= 1u && h <= 4u) {
      const uint8_t data_h4[16] = {
        0x01, 0x37, 0x20, 12,
        h, 0x03, 0x01, 0x08,
        0x07, 0xff, 0x4c, 0x00, 0x10, 0x02, 0x0b, h
      };
      u.tx_len = 0;
      feed_fragmented(q, data_h4, sizeof(data_h4));
      qbt_step(q);
      CHECK(u.tx_len == 16u);
    }
  }

  /* Enable all 6 sets in a single multi-set 0x2039 command */
  uint8_t enable_h4[6 + 6 * 4] = { 0x01, 0x39, 0x20, 2 + 6 * 4, 0x01, 6 };
  for (uint8_t h = 0; h < 6u; ++h) {
    enable_h4[6 + h * 4] = h;
  }
  u.tx_len = 0;
  feed_fragmented(q, enable_h4, sizeof(enable_h4));
  qbt_step(q);
  CHECK(u.tx_len == sizeof(enable_h4));

  struct qbt_stats st;
  qbt_get_stats(q, &st);
  CHECK(st.adv.configured_sets == 6u);
  CHECK(st.adv.active_sets == 6u);
  CHECK(st.adv.nonconn_active_sets == 5u); /* handles 1..5 */
  CHECK(st.adv.rpa_active_sets == 5u);     /* handle 0 native + handles 1..4 upgraded */
  CHECK(st.adv.configured_mask == 0x3fu);
  CHECK(st.adv.active_mask == 0x3fu);
  CHECK(st.adv.nonconn_mask == 0x3eu);
  CHECK(st.adv.rpa_mask == 0x1fu);
  CHECK(st.adv.continuity_mask == 0x1eu);
  CHECK(st.adv.continuity_payloads == 4u);
  CHECK(st.adv.rpa_native == 1u);
  CHECK(st.adv.rpa_upgraded == 5u); /* 1 seeded earlier + 4 learned */

  /* Verify simultaneous 2.4 GHz Wi-Fi coexistence clamping works without interference */
  qbt_set_wifi_coex(q, true);
  const uint8_t scan_h4[12] = {
    0x01, 0x41, 0x20, 0x08, 0x01, 0x00, 0x01, 0x01, 0x30, 0x00, 0x30, 0x00
  };
  u.tx_len = 0;
  feed_fragmented(q, scan_h4, sizeof(scan_h4));
  qbt_step(q);
  CHECK(u.tx_len == 12u);
  CHECK((u.tx_buf[8] | ((uint16_t)u.tx_buf[9] << 8)) == 80u);
  CHECK(q->stats.coex_clamps == 1u);

  /* Controller LE Advertising Set Terminated event (0x3e subevent 0x12) on handle 2 */
  const uint8_t term_ev[9] = { 0x04, 0x3e, 0x06, 0x12, 0x00, 0x02, 0x00, 0x00, 0x00 };
  CHECK(qbt_receive(q, term_ev, sizeof(term_ev)) == sizeof(term_ev));
  qbt_get_stats(q, &st);
  CHECK(st.adv.active_sets == 5u);
  CHECK((st.adv.active_mask & (1u << 2)) == 0u);

  /* Global disable (0x2039 Enable=0, Num_Sets=0) disables all remaining sets */
  const uint8_t disable_all_h4[6] = { 0x01, 0x39, 0x20, 0x02, 0x00, 0x00 };
  feed_fragmented(q, disable_all_h4, sizeof(disable_all_h4));
  qbt_step(q);
  qbt_get_stats(q, &st);
  CHECK(st.adv.active_sets == 0u);
  CHECK(st.adv.configured_sets == 6u);

  /* Remove handle 3 (0x203c), then clear all sets (0x203d) */
  const uint8_t rm_h4[5] = { 0x01, 0x3c, 0x20, 0x01, 0x03 };
  feed_fragmented(q, rm_h4, sizeof(rm_h4));
  qbt_step(q);
  qbt_get_stats(q, &st);
  CHECK(st.adv.configured_sets == 5u);
  CHECK(st.adv.set_removes == 1u);

  const uint8_t clr_sets_h4[4] = { 0x01, 0x3d, 0x20, 0x00 };
  feed_fragmented(q, clr_sets_h4, sizeof(clr_sets_h4));
  qbt_step(q);
  qbt_get_stats(q, &st);
  CHECK(st.adv.configured_sets == 0u);
  CHECK(st.adv.set_clears == 1u);

  /* Clear Resolving List (0x2029) wipes learned Local_IRK; in QBT_RPA_AUTO subsequent
   * NRPA 0x2035 must pass through untouched instead of using stale or unshared keys. */
  const uint8_t clr_rl_h4[4] = { 0x01, 0x29, 0x20, 0x00 };
  feed_fragmented(q, clr_rl_h4, sizeof(clr_rl_h4));
  qbt_step(q);
  qbt_get_stats(q, &st);
  CHECK(st.adv.resolving_clears == 1u);
  CHECK(st.adv.irk_source == QBT_IRK_NONE);

  u.tx_len = 0;
  feed_fragmented(q, nrpa_cmd0, sizeof(nrpa_cmd0));
  qbt_step(q);
  CHECK(memcmp(u.tx_buf, nrpa_cmd0, 11u) == 0);
  CHECK(q->stats.adv.nrpa_passthrough == 3u); /* 1 initial + 1 anonymous + 1 post-0x2029 */

  qbt_destroy(q);
}

/* Verify physical Xiaomi Pad 6S Pro WCN7850 (hamilton 2.0, hmtbtfw20.tlv) limits:
 * 16 concurrent advertising sets, 32 resolving-list entries, and multi-fragment
 * 1650-byte extended advertising data chains (Operations 0x01, 0x00, 0x02, 0x04). */
static void test_physical_wcn7850_hamilton_limits(void) {
  struct qbt_rpa_engine eng;
  struct qbt_adv_stats st;
  memset(&st, 0, sizeof(st));
  qbt_rpa_init(&eng);

  CHECK(QBT_ADV_SET_SLOTS == 16u);
  CHECK(QBT_WCN7850_RESOLVING_LIST_SIZE == 32u);
  CHECK(QBT_WCN7850_MAX_EXT_ADV_DATA_LEN == 1650u);

  uint8_t irk_le[16];
  for (unsigned i = 0; i < 16u; ++i) irk_le[i] = (uint8_t)(0x41u + i);

  /* Program all 32 hardware resolving-list entries via 0x2027 */
  for (unsigned idx = 0; idx < QBT_WCN7850_RESOLVING_LIST_SIZE; ++idx) {
    uint8_t rl[42];
    memset(rl, 0, sizeof(rl));
    rl[0] = 0x27; rl[1] = 0x20; rl[2] = 39;
    rl[4] = (uint8_t)idx;
    for (unsigned k = 0; k < 16u; ++k) rl[10 + k] = (uint8_t)(idx + k + 1u);
    memcpy(rl + 26, irk_le, 16);
    CHECK(!qbt_rpa_process_tx_cmd(&eng, rl, sizeof(rl), 1000ULL + idx, &st));
  }
  CHECK(st.resolving_adds == 32u);
  CHECK(st.irk_learned == 32u);

  /* Configure, upgrade NRPA->RPA, and enable all 16 WCN7850 hardware advertising sets */
  for (uint8_t h = 0; h < 16u; ++h) {
    uint8_t p[28];
    memset(p, 0, sizeof(p));
    p[0] = 0x36; p[1] = 0x20; p[2] = 25;
    p[3] = h;
    p[4] = 0x00; p[5] = 0x00; /* non-connectable extended */
    p[12] = 0x01;
    CHECK(!qbt_rpa_process_tx_cmd(&eng, p, sizeof(p), 10000ULL + h, &st));

    uint8_t a[10] = { 0x35, 0x20, 7, h, h, 0x22, 0x33, 0x44, 0x55, 0x10 };
    CHECK(qbt_rpa_process_tx_cmd(&eng, a, sizeof(a), 20000ULL + h, &st));
    CHECK(qbt_rpa_resolve_le(irk_le, a + 4));

    uint8_t en[9] = { 0x39, 0x20, 6, 0x01, 1, h, 0, 0, 0 };
    CHECK(!qbt_rpa_process_tx_cmd(&eng, en, sizeof(en), 30000ULL + h, &st));
  }
  CHECK(st.configured_sets == 16u);
  CHECK(st.active_sets == 16u);
  CHECK(st.nonconn_active_sets == 16u);
  CHECK(st.rpa_active_sets == 16u);
  CHECK(st.configured_mask == 0xffffu);
  CHECK(st.active_mask == 0xffffu);
  CHECK(st.rpa_mask == 0xffffu);

  /* Multi-fragment 0x2037 chain up to WCN7850 1650-byte ceiling + Operation 0x04 DID refresh:
   * First (0x01, 251 B with Apple 0x004C) + 5 * Intermediate (0x00, 251 B) + Last (0x02, 144 B) = 1650 B.
   * H4-stripped command size = 3 (HCI cmd hdr) + 4 (handle, op, frag_pref, data_len) + data_len. */
  uint8_t frag[7 + 251];
  memset(frag, 0xaa, sizeof(frag));
  frag[0] = 0x37; frag[1] = 0x20; frag[2] = 4 + 251;
  frag[3] = 7;    /* handle 7 */
  frag[4] = 0x01; /* First fragment */
  frag[5] = 0x01;
  frag[6] = 251;
  /* Embed valid AD structure: len=250, type=0xFF, Apple 0x004C */
  frag[7] = 250; frag[8] = 0xff; frag[9] = 0x4c; frag[10] = 0x00;
  CHECK(!qbt_rpa_process_tx_cmd(&eng, frag, sizeof(frag), 40000ULL, &st));

  for (unsigned mid = 0; mid < 5u; ++mid) {
    frag[4] = 0x00; /* Intermediate fragment (raw continuation bytes) */
    frag[7] = 0x00;
    CHECK(!qbt_rpa_process_tx_cmd(&eng, frag, sizeof(frag), 41000ULL + mid, &st));
  }
  uint8_t last_frag[7 + 144];
  memset(last_frag, 0xbb, sizeof(last_frag));
  last_frag[0] = 0x37; last_frag[1] = 0x20; last_frag[2] = 4 + 144;
  last_frag[3] = 7; last_frag[4] = 0x02; last_frag[5] = 0x01; last_frag[6] = 144;
  CHECK(!qbt_rpa_process_tx_cmd(&eng, last_frag, sizeof(last_frag), 42000ULL, &st));

  struct qbt_adv_slot *s7 = qbt_rpa_find_slot(&eng, 7, false);
  CHECK(s7 != NULL);
  CHECK(s7->last_data_len == 1650u);
  CHECK(s7->has_continuity);

  /* Operation 0x04 (Unchanged data, 0 bytes) must preserve 1650 B length and Continuity flag */
  uint8_t unch[7] = { 0x37, 0x20, 4, 7, 0x04, 0x01, 0 };
  CHECK(!qbt_rpa_process_tx_cmd(&eng, unch, sizeof(unch), 43000ULL, &st));
  CHECK(s7->last_data_len == 1650u);
  CHECK(s7->has_continuity);
  CHECK((st.continuity_mask & (1u << 7)) != 0u);

  qbt_rpa_wipe(&eng);
}

int main(void) {
  test_fips197_and_bt_core_spec_vectors();
  test_address_classification_and_prand_bounds();
  test_six_slot_continuity_rpa_and_h4_streaming();
  test_physical_wcn7850_hamilton_limits();
  printf("PASS: qbt rpa_test (%d checks)\n", g_checks);
  return 0;
}
