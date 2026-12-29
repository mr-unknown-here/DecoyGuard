namespace DecoyGuard {
// Public half of the release signing key. "Sign Release.ps1" fills this in.
// While it is empty, DecoyGuard never installs an update by itself: it only opens the release page.
public static class UpdateKey {
    public const string PublicXml = "<RSAKeyValue><Modulus>3LXj2V0b0rJg+skPHiBCfzlByJzfYn5u8qJTf8e9hcgIegOAqXRSK15XoTcViYUxnRDk9aN4Mm3qUHZA8Pg37UjpvmeKfqb7D6MU1nxkA0f0jn9MasR5HvGkNDWeY7bYsHfIzXC/mo6VVxIYHmOnHbvqscGD0CNxHgW8mS84UQMdBNWYV9/0Dfp6zJ8maqYtBD1tiLtsqdYQxqYAss/5QeleFLqQ7gYc9JMqHs1wY+LKki7xGdEPVL+nlrE8rDzRk9/NvwleC0KEF2ZkGpBm0aBZQtiEGTQ6eQ6bmjjh3S2UgYOj8bv4oJLJpEfrHcJDqmAI+ypCxMhIA80jsmUF6zx39/MPZ+3eaYL51kgzM7TVhVWEOKPK4dluZTf3ox+mgBxPCD93CVD6p62V7OWwNTmex0HWQOIkAECQMrQonk4pGdKwi6pxcBVRZpUt6dWo+b1LTVvWsVos+qBNxKLJJH3g4w6ejTxn4+Tn+Vwgrt2Tw+3zBv/XbK4XmNRuuc/p</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>";
}
}
