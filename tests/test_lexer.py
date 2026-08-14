from __future__ import annotations

import unittest

from lurith.lexer import LexError, decode_lua_string, lex


class LexerTests(unittest.TestCase):
    def test_comments_and_long_strings(self) -> None:
        source = "local x=[=[hello\nworld]=] -- comment\nreturn x"
        tokens = lex(source)
        self.assertEqual(1, sum(token.kind == "comment" for token in tokens))
        literal = next(token.value for token in tokens if token.kind == "string")
        self.assertEqual(b"hello\nworld", decode_lua_string(literal))

    def test_escape_decoding(self) -> None:
        self.assertEqual(b"A\nB!", decode_lua_string(r"'A\nB\x21'"))
        self.assertEqual("hé".encode(), decode_lua_string('"h\\u{e9}"'))
        self.assertEqual(b"ab c", decode_lua_string('"a\\z  \n b c"'))
        self.assertEqual("string", next(token.kind for token in lex('local x="a\\z  \n b"') if token.kind == "string"))
        self.assertEqual(b"a\nb", decode_lua_string('"a\\\r\nb"'))
        self.assertEqual("string", next(token.kind for token in lex('local x="a\\\r\nb"') if token.kind == "string"))
        self.assertEqual(bytes((255,)), decode_lua_string(r"'\255'"))

    def test_luau_interpolation_is_preserved_token(self) -> None:
        tokens = lex("local s = `hello {name}`")
        self.assertIn("interpolated_string", [token.kind for token in tokens])

    def test_unterminated_string_rejected(self) -> None:
        with self.assertRaises(LexError):
            lex("local x = 'oops")

    def test_number_does_not_consume_concat(self) -> None:
        significant = [token.value for token in lex("return 1..2") if token.kind != "whitespace"]
        self.assertEqual(["return", "1", "..", "2"], significant)


if __name__ == "__main__":
    unittest.main()
