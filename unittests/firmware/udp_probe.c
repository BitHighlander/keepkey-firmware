/* As in messages_probe.c, link the real implementation into the test binary.
 * Expose the receive socket so the driver can remove its queue marker without
 * changing the emulator's last sender or introducing a USB message. */
#include <stdbool.h>

#define emulatorSocketWrite kk_test_socket_write
#include "../../lib/emulator/udp.c"
#undef emulatorSocketWrite

/* Drop exactly one main-interface packet, after `skip` more are sent. Later
 * packets still reach the client, so a failed write cannot hide an unwanted
 * follow-up response. */
static int fail_write_in; /* 0: none, else the countdown to the lost packet */
void kk_test_fail_write(int skip) { fail_write_in = skip + 1; }
void kk_test_fail_next_write(void) { kk_test_fail_write(0); }
size_t emulatorSocketWrite(int iface, const void* buffer, size_t size) {
  if (iface == 0 && fail_write_in && !--fail_write_in) return 0;
  return kk_test_socket_write(iface, buffer, size);
}

int kkconfirm_receive_socket(void) { return usb_main.fd; }

void send_req_finished(void);
/* The first packet of the reply leaves and a later one is lost, so the
 * client may hold the signature. False if the reply fit in one packet and
 * nothing was lost. */
bool fail_final_signature_write(void) {
  kk_test_fail_write(1);
  send_req_finished();
  const bool lost = !fail_write_in;
  fail_write_in = 0;
  return lost;
}
