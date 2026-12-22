import { describe, expect, it } from "vitest";
import { estimatePassphrase, phraseEnterable } from "./passphrase";
import { WORDS, generateDicewarePassphrase } from "./fingerprint";
import { deriveFromPassphrase } from "./kdf";

describe("passphrase strength floor (spec §3.9.2)", () => {
  it("rejects four diceware words and accepts five", () => {
    // Four words is 44 bits. That holds against the join endpoint, which is
    // rate limited — but not against someone who has taken the server and is
    // grinding the captured verifier offline, where 44 bits is a few years
    // and 55 is longer than the room could conceivably matter. The Generate
    // button produces five words for exactly this reason.
    expect(estimatePassphrase("copper lantern harbor thistle").ok).toBe(false);
    expect(estimatePassphrase("copper lantern harbor thistle quartz").ok).toBe(true);
  });

  it("refuses common weak passphrases outright", () => {
    for (const p of ["password", "123456789012", "correct horse", "abc", ""]) {
      expect(estimatePassphrase(p).ok).toBe(false);
    }
  });

  it("accepts long mixed-charset phrases", () => {
    const v = estimatePassphrase("correct-horse-battery-staple-42!");
    expect(v.ok).toBe(true);
  });

  it("three diceware words still clear the floor (33+ bits? no: 33 bits refuses)", () => {
    const three = estimatePassphrase("cupcake gout ozone");
    expect(three.dicewareWords).toBe(3);
    expect(three.ok).toBe(false);
  });
});

describe("what the estimate credits", () => {
  it("credits a repeated word once, and a word shorter than three letters not at all", () => {
    for (const p of ["a a a a a", "the the the the the", "password password password password password", "ox ox ox ox ox ox"]) {
      expect(estimatePassphrase(p).ok).toBe(false);
    }
    expect(estimatePassphrase("copper lantern copper lantern copper").ok).toBe(false);
  });

  it("is not fooled by one character added at the end", () => {
    for (const p of ["a a a a a!", "a a a a a1", "the the the the the!", "ox ox ox ox ox ox!", "abcabcabc!", "Aa1!Aa1!Aa1!x"]) {
      expect(estimatePassphrase(p).ok, p).toBe(false);
    }
    expect(estimatePassphrase("Xk9#mP2$qL").ok).toBe(true);
  });

  it("reports words from the Generate list, counted once, and only when every word is one", () => {
    expect(estimatePassphrase("bulk cloak cupcake bulk disengage emptier").dicewareWords).toBe(5);
    expect(estimatePassphrase("bulk cloak cupcake disengage meadow").dicewareWords).toBe(0);
    expect(estimatePassphrase("go to the big red barn now").dicewareWords).toBe(0);
  });

  it("credits a repeated pattern once", () => {
    for (const p of ["Aa1!Aa1!Aa1!", "Xy9#Xy9#Xy9#Xy9#", "abc123abc123abc123"]) {
      expect(estimatePassphrase(p).ok).toBe(false);
    }
  });

  it("still accepts what Generate makes, every time", () => {
    for (let i = 0; i < 20000; i++) {
      const p = generateDicewarePassphrase(5);
      expect(new Set(p.split(" ")).size).toBe(5);
      expect(estimatePassphrase(p).ok).toBe(true);
    }
  });
});

describe("patterns the estimate knows (second look at the strength check)", () => {
  // Every one of these scored 55 bits or more and passed, at room creation
  // and at a member's check of a new passphrase in a removal commit.
  const reported = [
    "aaa aaaa aaaaa aaaaaa aaaaaaa",
    "aaa-aaaa-aaaaa-aaaaaa-aaaaaaa",
    "abc abcd abcde abcdef abcdefg",
    "qwe qwer qwert qwerty qwertyu",
    "qwe rty uio asd fgh",
    "aaa bbb ccc ddd eee",
    "one two three four five",
    "P@ssw0rd!",
    "Summer2024!",
    "Tr0ub4dor&3",
    "Qwerty123!",
    "1qaz2wsx3edc",
    "December2026",
  ];

  it("refuses every patterned or common passphrase the review found passing", () => {
    for (const p of reported) expect(estimatePassphrase(p).ok, p).toBe(false);
  });

  it("refuses the same patterns in other shapes", () => {
    for (const p of [
      "abc def ghi jkl mno pqr",
      "zyx wvu tsr qpo nml",
      "123 1234 12345 123456 1234567",
      "zxcvbnm asdfghjkl qwertyuiop",
      "!QAZ@WSX#EDC$RFV",
      "1qaz 2wsx 3edc 4rfv 5tgb",
      "one two three four five six seven",
      "twenty thirty forty fifty sixty seventy",
      "P@55w0rd2024!",
      "Dragon1987$",
      "iloveyou iloveyou2024",
      "Monday Tuesday Wednesday Thursday",
      "summer winter autumn spring",
      "hello world 2024!",
      "lantern lanterns lanternss lanternsss",
      "abcabcabcabcabcabc!",
      "xyzzy xyzzyx xyzzyxy xyzzyxyz",
    ]) {
      expect(estimatePassphrase(p).ok, p).toBe(false);
    }
  });

  it("still accepts random passwords and long phrases of real words", () => {
    for (const p of [
      "Xk9#mP2$qL",
      "kT9vQ2mXpL7wR4nB8sYz",
      "j8#Lq2!vRt6^Zp0w",
      "violet harbour copper lantern meadow quartz",
      "correct-horse-battery-staple-42!",
      "bulk cloak cupcake disengage emptier",
      "Bulk-Cloak-Cupcake-Disengage-Emptier",
    ]) {
      expect(estimatePassphrase(p).ok, p).toBe(true);
    }
  });

  it("keeps a whole Generate passphrase at 55 bits however its words happen to look", () => {
    for (let i = 0; i < 2000; i++) {
      expect(estimatePassphrase(generateDicewarePassphrase(5)).bits).toBe(55);
    }
  });

  it("answers quickly for very long input", () => {
    const t0 = performance.now();
    estimatePassphrase("a".repeat(5000) + "b");
    estimatePassphrase("Xk9#mP2$qL".repeat(500));
    estimatePassphrase(Array.from({ length: 400 }, (_, i) => `w${i}x`).join(" "));
    expect(performance.now() - t0).toBeLessThan(500);
    expect(estimatePassphrase("a".repeat(5000) + "b").ok).toBe(false);
  });
});

describe("review of the rewritten check", () => {
  // A seeded generator, so the random-password rates below are the same on
  // every run.
  function seeded(seed: number) {
    let x = seed >>> 0;
    return () => ((x = (Math.imul(x, 1103515245) + 12345) >>> 0) / 4294967296);
  }
  const P94 = Array.from({ length: 94 }, (_, i) => String.fromCharCode(33 + i)).join("");
  const A62 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  const randomFrom = (rnd: () => number, set: string, n: number) =>
    Array.from({ length: n }, () => set[Math.floor(rnd() * set.length)]).join("");

  it("scores words joined by marks, underscores, capitals or digits as the words they are", () => {
    for (const p of [
      "the_cat_sat_on_the_mat",
      "the.cat.sat.on.the.mat",
      "the,cat,sat,on,the,mat",
      "the/cat/sat/on/the/mat",
      "the+cat+sat+on+the+mat",
      "the cat_sat on.the mat",
      "TheCatSatOnTheMat",
      "thecatsatonthemat",
      "Thecatsatonthemat1",
      "i_love_you_forever",
      "ILoveYouForever",
      "never_gonna_give_you_up",
      "NeverGonnaGiveYouUp",
      "may.the.force.be.with.you",
      "MayTheForceBeWithYou",
      "to_be_or_not_to_be",
      "hello_world",
      "Hello_World_2024",
      "correct_horse_battery_staple",
      "CorrectHorseBatteryStaple",
      "Houston, we have a problem.",
      "Don't worry, be happy!",
      "Elementary, my dear Watson",
      "Here's Johnny!",
      "Show me the money!",
      "Butterfly2024!",
      "Chelsea2024!",
      "Liverpool1!",
      "Elephant1990!",
      "Michelle1985!",
      "Pineapple123!",
      "Rainbow2023!",
      "Fuckyou123!",
      "Starbucks2025",
      "Brooklyn2026!",
      "Jesus4ever!",
      "Ginger2020!",
      "Snoopy1234!",
      "Alexander1987!",
      "Olivia2019!",
      "Drowssap2024!",
      "enihsnus!2024",
    ]) {
      expect(estimatePassphrase(p).ok, p).toBe(false);
    }
  });

  it("still passes strong input, and random passwords as often as before", () => {
    for (const p of [
      "unwoven fiddle prance cubicle smudge",
      "tannery viscosity oboe snooze wiring",
      "jukebox fondue gazette quarry nimble",
      "kT9vQ2mXpL",
      "8f3a9c2e1b7d4f60",
      "Zx4!rT9#qB2&",
      "pX3n7Vq9bL2m",
      "q8vz7xk2jw4n",
      "4c7b1e9f2a6d8e3b",
      "RqTjLmXvBnK",
      "Xk9#mP2$qL",
      "aB#cd%Ef!gh",
      "xqzvjkwpfmlqzrtyvbnkwpqzjvbmxkqwzt",
    ]) {
      expect(estimatePassphrase(p).ok, p).toBe(true);
    }
    const rnd = seeded(987654321);
    for (const set of [P94, A62]) {
      let pass16 = 0;
      let pass12 = 0;
      for (let i = 0; i < 2000; i++) {
        if (estimatePassphrase(randomFrom(rnd, set, 16)).ok) pass16 += 1;
        if (estimatePassphrase(randomFrom(rnd, set, 12)).ok) pass12 += 1;
      }
      // Pulling apart costs random passwords a little (the second review's
      // trade): measured 99.8 to 100% at 16 characters and 98.5 to 99.2% at
      // 12 for these two alphabets.
      expect(pass16).toBeGreaterThanOrEqual(1990);
      expect(pass12).toBeGreaterThanOrEqual(1960);
    }
  });

  it("keeps Generate's words strong however they are joined", () => {
    for (let i = 0; i < 20000; i++) {
      const g = generateDicewarePassphrase(5);
      expect(estimatePassphrase(g).bits).toBe(55);
    }
    // Five different list words, drawn as Generate draws them but from a
    // seeded generator, so this checks the same 20,000 phrases on every run.
    // It used to draw them at random and fail about one run in twelve: a few
    // phrases in a hundred thousand, written in camel case, scored 48 because
    // a list word that is also a number word ("Twelve", "Sixteen") was
    // priced as a number word wherever it stood.
    const rnd = seeded(0x5eed);
    let underscore = Infinity;
    let camel = Infinity;
    for (let i = 0; i < 20000; i++) {
      const words = new Set<string>();
      while (words.size < 5) words.add(WORDS[Math.floor(rnd() * WORDS.length)]);
      const w = [...words];
      underscore = Math.min(underscore, estimatePassphrase(w.join("_")).bits);
      camel = Math.min(camel, estimatePassphrase(w.map((x) => x[0].toUpperCase() + x.slice(1)).join("")).bits);
    }
    expect(underscore).toBeGreaterThanOrEqual(50);
    expect(camel).toBeGreaterThanOrEqual(50);
  });

  it("keeps a Generate word that is also a number word at a list word's worth when it stands alone", () => {
    // The phrases that scored 48 in camel case (final server review).
    for (const p of [
      "NineteenSlapstickDecodeTwelveVisibly",
      "UnmixedNineteenContriteFreehandSixteen",
      "CollectorSixteenOnyxDefiantTwelve",
      "PrudishlyTwelveNineteenDeedCitrus",
    ]) {
      expect(estimatePassphrase(p).bits, p).toBeGreaterThanOrEqual(50);
    }
    // Number words in a row are still worth little, joined or not.
    for (const p of ["OneTwoThreeFourFive", "onetwothreefourfive", "one_two_three_four_five", "TwelveSixteenNineteenTwentyThirty"]) {
      expect(estimatePassphrase(p).ok, p).toBe(false);
    }
  });

  it("scores letters typed without spaces as words, not as one word however long", () => {
    // Glued Generate words are recognised: nearly every one passes.
    let glued = 0;
    for (let i = 0; i < 2000; i++) if (estimatePassphrase(generateDicewarePassphrase(5).split(" ").join("")).ok) glued += 1;
    expect(glued).toBeGreaterThanOrEqual(1970);
    // Thirty-four random letters pass; a glued sentence does not.
    expect(estimatePassphrase("xqzvjkwpfmlqzrtyvbnkwpqzjvbmxkqwzt").ok).toBe(true);
    for (const p of ["thecatsatonthemat", "iloveyouforever", "letmeinplease"]) expect(estimatePassphrase(p).ok, p).toBe(false);
  });

  it("prices a word that extends the one before by what it adds, so long chains stay weak", () => {
    for (const k of [8, 10]) {
      expect(estimatePassphrase(Array.from({ length: k }, (_, i) => "a".repeat(i + 3)).join(" ")).ok).toBe(false);
      expect(estimatePassphrase(Array.from({ length: k }, (_, i) => "abcdefghijklm".slice(0, i + 3)).join(" ")).ok).toBe(false);
      expect(estimatePassphrase(Array.from({ length: k }, (_, i) => "qwertyuiopas".slice(0, i + 3)).join(" ")).ok).toBe(false);
    }
  });

  it("sees two walks woven together", () => {
    for (const p of ["q1w2e3r4t5", "q1w2e3r4t5y6", "a1b2c3d4e5f6", "1a2b3c4d5e"]) expect(estimatePassphrase(p).ok, p).toBe(false);
  });

  it("answers in bounded time for long runs of number words", () => {
    // Estimator review round 4, E3: the number-run search re-walked every
    // run for each of its ends to price its capitals, so 16 distinct
    // 255-character tokens of camel-case number words took about 230 ms.
    const words = ["One", "Two", "Six", "Ten"];
    const token = (seed: number) => {
      let x = "";
      let r = (seed * 2654435761) >>> 0;
      while (x.length < 255) {
        r = (Math.imul(r, 1103515245) + 12345) >>> 0;
        x += words[r % 4];
      }
      return x.slice(0, 255);
    };
    const input = Array.from({ length: 16 }, (_, i) => token(i + 1)).join(" ");
    estimatePassphrase(input + " x"); // warm up on a twin
    let fastest = Infinity;
    for (let run = 0; run < 5; run++) {
      const t0 = performance.now();
      expect(estimatePassphrase(input).ok).toBe(false);
      fastest = Math.min(fastest, performance.now() - t0);
    }
    expect(fastest).toBeLessThan(100);
  });

  it("answers in bounded time for crafted long input", () => {
    // Many short words that are starts of many long ones made every long word
    // be described again for each: about a second per call.
    for (const m of [20, 50]) {
      const befores = Array.from({ length: m }, (_, i) => "a".repeat(i + 1));
      const n = Math.floor((4096 - befores.join(" ").length - 1) / 257);
      const longs = Array.from({ length: n }, (_, i) => "a".repeat(250) + String.fromCharCode(0x62 + i).repeat(5));
      const input = [...befores, ...longs].join(" ");
      estimatePassphrase(input.replace(/b/g, "c")); // warm up on a twin
      // The fastest of five runs: a loaded machine only ever adds time to a
      // run, while the slow path this guards against was slow in every run.
      let fastest = Infinity;
      for (let run = 0; run < 5; run++) {
        const t0 = performance.now();
        estimatePassphrase(input);
        fastest = Math.min(fastest, performance.now() - t0);
      }
      // 80 ms at worst on a laptop, a second on the slow path; CI machines
      // are a few times slower than the laptop.
      expect(fastest).toBeLessThan(800);
    }
  });
});

describe("second review of the rewritten check", () => {
  function seeded(seed: number) {
    let x = seed >>> 0;
    return () => ((x = (Math.imul(x, 1103515245) + 12345) >>> 0) / 4294967296);
  }
  const randomFrom = (rnd: () => number, set: string, n: number) =>
    Array.from({ length: n }, () => set[Math.floor(rnd() * set.length)]).join("");

  it("pulls a phrase apart even with one stray piece, or words of few vowels", () => {
    for (const p of [
      "the_cat_sat_on_the_mat_x",
      "x_the_cat_sat_on_the_mat",
      "never_gonna_give_you_up_k",
      "John_F_Kennedy_1963",
      "JohnFKennedy1963",
      "TheCatSatOnTheMatX",
      "ToBeOrNotToBeThatIsTheQuestion",
      "Butterfly2024!x",
      "Spring_Street_2024!",
      "Church_Street_2024",
      "Strong_Password_123",
      "StrongPassword2024!",
      "French_Fries_2024",
      "Schmidt_1990!",
      "the_strength_of_ten",
      "KnightsTemplar1119",
      "Twelfth_Night_1602",
    ]) {
      expect(estimatePassphrase(p).ok, p).toBe(false);
    }
  });

  it("prices letters typed without spaces at about what English carries", () => {
    for (const p of [
      "tobeornottobethatisthequestion",
      "TOBEORNOTTOBETHATISTHEQUESTION",
      "iwanttoholdyourhandforever",
      "maytheforcebewithyoualways",
      "iloveyouwithallmyheartforever",
      "happybirthdaytoyouhappybirthday",
      "onetwothreefourfivesixseveneight",
    ]) {
      expect(estimatePassphrase(p).ok, p).toBe(false);
    }
    // Random lower-case letters need 34 to pass.
    const rnd = seeded(31337);
    for (let i = 0; i < 200; i++) {
      expect(estimatePassphrase(randomFrom(rnd, "abcdefghijklmnopqrstuvwxyz", 34)).ok).toBe(true);
      expect(estimatePassphrase(randomFrom(rnd, "abcdefghijklmnopqrstuvwxyz", 33)).ok).toBe(false);
    }
  });

  it("never scores a character higher for what NFKC expands it to", () => {
    // One or a few typed characters that expand to many: the score of the
    // passphrase as typed is kept when it is lower.
    for (const p of ["\ufdfa", "\ufdfa\ufdfb", "\u2474\u2475\u2476\u2477\u2478", "\u3300\u3301\u3302", "\u0645\u062d\u0645\u062f \ufdfa"]) {
      expect(estimatePassphrase(p).ok, p).toBe(false);
    }
    expect(estimatePassphrase("\ufdfa").bits).toBeLessThan(20);
    // Folding still lowers what it should.
    expect(estimatePassphrase("\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44\uff11\uff12\uff13").bits).toBeLessThan(20);
  });

  it("reads full-width letters and digits as the ordinary ones, for the estimate only", () => {
    for (const p of [
      "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44\uff11\uff12\uff13",
      "\uff34\uff48\uff45\uff23\uff41\uff54\uff33\uff41\uff54\uff2f\uff4e\uff34\uff48\uff45\uff2d\uff41\uff54",
      "Butterfly\uff12\uff10\uff12\uff14\uff01",
    ]) {
      expect(estimatePassphrase(p).ok, p).toBe(false);
    }
  });
});

describe("scripts without capitals, and digits outside ASCII", () => {
  // Each letter used to be priced as a random symbol, about five bits, so one
  // everyday phrase of ten characters passed.
  const CASELESS = [
    "ありがとうございます",
    "おはようございます",
    "안녕하세요반갑습니다",
    "ضصثقفغعهخح",
    "كلمةالسرسرية",
    "السلام عليكم ورحمة",
    "שלוםעולםשלי",
    "नमस्तेदुनिया",
    "สวัสดีครับ",
    "你好世界欢迎光临",
    "一二三四五六七八九十",
  ];

  it("refuses everyday phrases and keyboard rows, alone or dressed up with marks and digits", () => {
    for (const p of CASELESS) {
      for (const dressed of [p, p + "!", p + "2024!", "2024" + p, p + p, `"${p}"`, "hello" + p]) {
        expect(estimatePassphrase(dressed).ok, dressed).toBe(false);
      }
    }
    for (const p of ["你好_世界_欢迎_光临", "你好・世界・欢迎・光临", "日本2024日本東京!!"]) expect(estimatePassphrase(p).ok, p).toBe(false);
  });

  it("prices a run of such letters as a lower-case word of the same length, never higher", () => {
    // Letters with no word or pattern in them, so the length alone decides.
    const latin = "xqzvjkwpfmlqzrtyvbnkwpqzjvbmxkqwztpfhg";
    const kana = "ぬきそめらひとちかわねむふまてゆすろこけやおつうれあにへみいせさしはりなほん";
    for (let n = 3; n <= latin.length; n++) {
      const one = estimatePassphrase(kana.slice(0, n)).bits;
      expect(one, `${n} letters`).toBeLessThanOrEqual(estimatePassphrase(latin.slice(0, n)).bits);
      expect(one, `${n} letters`).toBeGreaterThan(0);
    }
    expect(estimatePassphrase(kana.slice(0, 34)).ok).toBe(true);
  });

  it("accepts five words of a phrase, as it does in English", () => {
    for (const p of ["たいよう さくらんぼ みずうみ ゆきだるま はちみつ", "ياسمين مصباح نافذة برتقال سفينة"]) {
      expect(estimatePassphrase(p).ok, p).toBe(true);
    }
  });

  it("reads any script's digits as the ASCII ones: runs, years, repeats and keyboard walks included", () => {
    const zeros = [0x0660, 0x06f0, 0x0966, 0x0e50, 0x17e0, 0xff10, 0x1d7ce, 0x1d7d8, 0x1fbf0];
    for (const ascii of ["1234567890", "9876543210", "2024", "11112222", "3141592653", "Butterfly2024!", "qwerty123", "1qaz2wsx3edc", "8302957164027395"]) {
      for (const zero of zeros) {
        const p = ascii.replace(/[0-9]/g, (d) => String.fromCodePoint(zero + Number(d)));
        expect(estimatePassphrase(p).bits, p).toBe(estimatePassphrase(ascii).bits);
        expect(estimatePassphrase(p).ok, p).toBe(estimatePassphrase(ascii).ok);
      }
    }
  });

  it("answers in bounded time for long runs of them", () => {
    const inputs = ["あ".repeat(4096), "あいうえお1".repeat(700), "\u0661\u0662\u0665".repeat(1400), "नमस्ते ".repeat(600)];
    for (const p of inputs) {
      estimatePassphrase(p + "x"); // warm up
      let fastest = Infinity;
      for (let run = 0; run < 3; run++) {
        const t0 = performance.now();
        estimatePassphrase(p);
        fastest = Math.min(fastest, performance.now() - t0);
      }
      // 240 ms on a laptop for the longest input the page takes. CI machines are
      // a few times slower.
      expect(fastest).toBeLessThan(1500);
    }
  });
});

describe("a passphrase a person can type back", () => {
  it("accepts ordinary passphrases, other scripts included", () => {
    for (const p of ["violet harbour copper lantern meadow quartz", "correct-horse-battery-staple-42!", "Ünïcödé wörds hère ok", "日本語のパスフレーズ"]) {
      expect(phraseEnterable(p)).toBe(true);
    }
  });

  it("refuses spacing and characters a password field changes or nobody can see", () => {
    const bad = [
      "",
      " leading space",
      "trailing space ",
      "double  space",
      "new\nline",
      "tab\there",
      "no\u00a0break",
      "zero\u200bwidth",
      "right\u202eto left",
      "line\u2028separator",
      "lone \ud800 surrogate",
      "e\u0301 not composed",
      "hangul\u3164filler",
      "grapheme\u034fjoiner",
      "braille\u2800blank",
      "khmer\u17b4vowel",
    ];
    for (const p of bad) expect(phraseEnterable(p), JSON.stringify(p)).toBe(false);
  });
});

describe("characters this browser does not know", () => {
  it("are refused by the page that makes the passphrase, not by the members who receive it", () => {
    const unassigned = "new \u0378 char";
    expect(phraseEnterable(unassigned)).toBe(true);
    expect(phraseEnterable(unassigned, { refuseUnassigned: true })).toBe(false);
  });
});

describe("KDF integration", () => {
  it("same passphrase and salt give the same material; different salt does not", async () => {
    const s1 = new Uint8Array(16).fill(1);
    const s2 = new Uint8Array(16).fill(2);
    const small = { mKib: 8192 };
    const a = await deriveFromPassphrase("test phrase", s1, small);
    const b = await deriveFromPassphrase("test phrase", s1, small);
    const c = await deriveFromPassphrase("test phrase", s2, small);
    const hex = (b: Uint8Array) => Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
    expect(hex(a.material)).toBe(hex(b.material));
    expect(hex(a.material)).not.toBe(hex(c.material));
  });
});
