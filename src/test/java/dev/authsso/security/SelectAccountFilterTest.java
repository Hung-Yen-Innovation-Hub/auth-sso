package dev.authsso.security;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class SelectAccountFilterTest {

  @ParameterizedTest
  @CsvSource({
      "a=1&prompt=select_account&b=2,        a=1&b=2",
      "a=1&prompt=login+select_account,      a=1&prompt=login",
      "prompt=select_account%20consent&a=%26, prompt=consent&a=%26",
      "a=1&%70rompt=select%5Faccount,        a=1",
      "prompt=login&prompt=select_account,   prompt=login",
  })
  void removesOnlySelectAccount(String query, String expected) {
    String rest = SelectAccountFilter.withoutSelectAccount(query);
    assertThat(rest).isEqualTo(expected);
    assertThat(SelectAccountFilter.withoutSelectAccount(rest)).as("does not match again").isNull();
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "a=1", "prompt", "prompt=login", "x=select_account", "prompt=select_accounts",
      "prompt=none+select_account", "bad=%zz"})
  void leavesOtherRequestsAlone(String query) {
    assertThat(SelectAccountFilter.withoutSelectAccount(query)).isNull();
  }

  @Test
  void acceptsNoQuery() {
    assertThat(SelectAccountFilter.withoutSelectAccount(null)).isNull();
  }
}
