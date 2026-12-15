package dev.authsso.model;

import java.util.List;

public record Page<T>(List<T> items, long total, int page, int size) {
  public int pages() {
    return (int) Math.max(1, (total + size - 1) / size);
  }

  public boolean hasPrev() {
    return page > 0;
  }

  public boolean hasNext() {
    return page + 1 < pages();
  }
}
