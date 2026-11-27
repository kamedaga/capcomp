CFLAGS = -O2 -Wall -Wextra -fPIC

classiczpoline.so: zpoline.c hook.S
	$(CC) $(CFLAGS) -shared -o $@ $^ -lopcodes
