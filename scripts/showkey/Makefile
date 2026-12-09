TOPDIR   ::= $(shell realpath ../..)
BASEDIR  ::= $(TOPDIR)/src
LIBTOOL  ::= $(TOPDIR)/libtool
# Reuse the compiler and sanitizer settings of the configured project.
CC       ::= $(shell sed -n 's/^CC = //p' $(BASEDIR)/Makefile)
SANITIZE ::= $(filter -fsanitize=%,$(shell sed -n 's/^CFLAGS = //p' $(BASEDIR)/Makefile))
SOURCES  ::= showkey.c $(BASEDIR)/contrib/base64.c
CFLAGS   ::= -Wall -Wextra -O0 -ggdb3 $(SANITIZE) -include $(BASEDIR)/config.h -I$(BASEDIR)
LIBS     ::= $(BASEDIR)/libknot.la

all: showkey

showkey: $(SOURCES)
	$(LIBTOOL) --tag=CC --mode=link $(CC) $(CFLAGS) $^ $(LIBS) -o $@

clean:
	$(LIBTOOL) --mode=clean rm -f showkey

.PHONY: all clean
