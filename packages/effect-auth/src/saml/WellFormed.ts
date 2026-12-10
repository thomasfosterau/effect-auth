/**
 * A single linear pass over a decoded `SAMLResponse` that refuses anything
 * that is not plain, shallow, well-formed XML before node-saml parses it.
 * node-saml's `parseDomFromString` lets xmldom carry on after each error, and
 * xmldom's recovery is superlinear, so a malformed 48 KB body costs seconds of
 * synchronous CPU on an unauthenticated route. Hand-written rather than a
 * regular expression so that no input can make it backtrack.
 *
 * @internal
 */
import * as Arr from "effect/Array";
import * as HashSet from "effect/HashSet";
import * as Option from "effect/Option";

/** The deepest element nesting accepted. A SAML Response nests about a dozen deep. */
export const MAX_ELEMENT_DEPTH = 64;

const isSpace = (code: number): boolean =>
  code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;

const isNameStart = (code: number): boolean =>
  (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a) || code === 0x5f || code >= 0x80;

const isNameChar = (code: number): boolean =>
  isNameStart(code) ||
  (code >= 0x30 && code <= 0x39) ||
  code === 0x2d ||
  code === 0x2e ||
  code === 0x3a;

/** The five predefined entities and character references; nothing else is defined here. */
const KNOWN_REFERENCE = /^&(?:lt|gt|amp|quot|apos|#[0-9]{1,7}|#x[0-9A-Fa-f]{1,6});/;

/** The longest reference {@link KNOWN_REFERENCE} accepts, so a check reads a bounded slice. */
const MAX_REFERENCE_LENGTH = 10;

const hasUnknownReference = (text: string): boolean => {
  for (let at = text.indexOf("&"); at !== -1; at = text.indexOf("&", at + 1)) {
    if (!KNOWN_REFERENCE.test(text.slice(at, at + MAX_REFERENCE_LENGTH))) return true;
  }
  return false;
};

class Malformed {
  readonly message: string;
  constructor(message: string) {
    this.message = message;
  }
}

const malformed = (message: string): never => {
  throw new Malformed(`SAMLResponse is not well-formed XML: ${message}`);
};

/** A cursor over the document; every method advances it, so the pass is linear. */
class Scanner {
  at = 0;
  readonly xml: string;
  constructor(xml: string) {
    this.xml = xml;
  }

  code(): number {
    return this.xml.charCodeAt(this.at);
  }

  skipSpace(): void {
    while (this.at < this.xml.length && isSpace(this.code())) this.at++;
  }

  name(what: string): string {
    const start = this.at;
    if (!isNameStart(this.code())) malformed(`expected ${what} at offset ${start}`);
    this.at++;
    while (this.at < this.xml.length && isNameChar(this.code())) this.at++;
    return this.xml.slice(start, this.at);
  }

  expect(char: string): void {
    if (this.xml[this.at] !== char) malformed(`expected "${char}" at offset ${this.at}`);
    this.at++;
  }

  /** Move past the next `terminator`, returning what it skipped. */
  until(terminator: string, what: string): string {
    const end = this.xml.indexOf(terminator, this.at);
    if (end === -1) malformed(`unterminated ${what}`);
    const skipped = this.xml.slice(this.at, end);
    this.at = end + terminator.length;
    return skipped;
  }

  /** The attributes of a start tag, ending on `>` or `/>`. Answers whether it closed itself. */
  attributes(): boolean {
    let seen = HashSet.empty<string>();
    for (;;) {
      const before = this.at;
      this.skipSpace();
      const code = this.code();
      if (code === 0x3e || code === 0x2f) {
        this.at++;
        if (code === 0x2f) this.expect(">");
        return code === 0x2f;
      }
      if (this.at === before) {
        malformed(`expected whitespace before an attribute at offset ${before}`);
      }
      const name = this.attribute();
      if (HashSet.has(seen, name)) malformed(`duplicate attribute "${name}"`);
      seen = HashSet.add(seen, name);
    }
  }

  /** One `name = "value"`, answering its name. */
  attribute(): string {
    const name = this.name("an attribute name");
    this.skipSpace();
    this.expect("=");
    this.skipSpace();
    const quote = this.xml[this.at];
    if (quote !== '"' && quote !== "'") malformed(`unquoted attribute "${name}"`);
    this.at++;
    const value = this.until(quote ?? '"', `attribute "${name}"`);
    if (value.includes("<")) malformed(`"<" in attribute "${name}"`);
    if (hasUnknownReference(value)) malformed(`undefined entity in attribute "${name}"`);
    return name;
  }
}

/** The element structure: the open elements and whether the root has closed. */
class Document extends Scanner {
  readonly open: Array<string> = [];
  rootClosed = false;

  /** Character data up to `end` (exclusive), or to the end of the input. */
  text(end: number): void {
    const text = this.xml.slice(this.at, end === -1 ? this.xml.length : end);
    if (Arr.isReadonlyArrayEmpty(this.open) && text.trim() !== "") {
      malformed("text outside the root element");
    }
    if (hasUnknownReference(text)) malformed("undefined entity in text");
  }

  /** The markup after a `<`. */
  markup(): void {
    const next = this.xml[this.at];
    if (next === "!" || next === "?") this.declaration();
    else if (next === "/") this.endTag();
    else this.startTag();
  }

  /** A comment, CDATA section or processing instruction; never a `DOCTYPE`. */
  declaration(): void {
    const rest = (prefix: string) => this.xml.startsWith(prefix, this.at);
    if (rest("!--")) {
      this.at += 3;
      this.until("-->", "comment");
    } else if (rest("![CDATA[")) {
      if (Arr.isReadonlyArrayEmpty(this.open)) malformed("CDATA outside the root element");
      this.at += 8;
      this.until("]]>", "CDATA section");
    } else if (rest("?")) {
      this.at += 1;
      this.until("?>", "processing instruction");
    } else {
      malformed("document type declarations are not accepted");
    }
  }

  endTag(): void {
    this.at += 1;
    const name = this.name("an end tag name");
    this.skipSpace();
    this.expect(">");
    if (this.open.pop() !== name) malformed(`end tag "${name}" does not match its start tag`);
    if (Arr.isReadonlyArrayEmpty(this.open)) this.rootClosed = true;
  }

  startTag(): void {
    if (this.rootClosed) malformed("a second root element");
    const name = this.name("a tag name");
    if (this.attributes()) {
      if (Arr.isReadonlyArrayEmpty(this.open)) this.rootClosed = true;
      return;
    }
    this.open.push(name);
    if (this.open.length > MAX_ELEMENT_DEPTH) {
      malformed(`elements nest deeper than ${MAX_ELEMENT_DEPTH}`);
    }
  }

  finish(): void {
    if (this.rootClosed) return;
    malformed(
      Option.match(Arr.last(this.open), {
        onNone: () => "no root element",
        onSome: (name) => `"${name}" is never closed`,
      }),
    );
  }
}

/**
 * Why `xml` is refused, or none when it is one well-formed element at most
 * {@link MAX_ELEMENT_DEPTH} deep with no document type declaration and only
 * the predefined entities. Runs in time linear in the length of `xml`.
 */
export const wellFormedProblem = (xml: string): Option.Option<string> => {
  const document = new Document(xml);
  try {
    for (;;) {
      const next = xml.indexOf("<", document.at);
      document.text(next);
      if (next === -1) break;
      document.at = next + 1;
      document.markup();
    }
    document.finish();
    return Option.none();
  } catch (error) {
    if (error instanceof Malformed) return Option.some(error.message);
    throw error;
  }
};
