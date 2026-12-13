/* Independent compiler input for the R2 read-only check. No executable entry. */
static const char preview[] = "Preview";

static unsigned label_width(unsigned scale) {
    return scale * (sizeof(preview) - 1);
}

unsigned preview_width(unsigned scale, unsigned padding) {
    if (scale == 0)
        return padding;
    return label_width(scale) + padding;
}

const char *preview_label(void) {
    return preview;
}
