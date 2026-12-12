/* As in messages_probe.c, link the real implementation into the test binary.
 * Expose the receive socket so the driver can remove its queue marker without
 * changing the emulator's last sender or introducing a USB message. */
#include "../../lib/emulator/udp.c"

int kkconfirm_receive_socket(void) { return usb_main.fd; }
