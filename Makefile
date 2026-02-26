MAIN=src/main.rs

default: $(MAIN)
	rustc $(MAIN)

clean:
	rm -f main