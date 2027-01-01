/* GAP-23 fixture: the smallest library with code and data in separate PT_LOAD segments. */
int tiny_counter = 7;

int tiny_add(int a, int b) { return a + b + tiny_counter; }
