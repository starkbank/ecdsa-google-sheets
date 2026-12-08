Curve = {};

Curve.CurveFp = function(A, B, P, N, Gx, Gy, name, oid){
  this.A = A;
  this.B = B;
  this.P = P;
  this.N = N;
  this.G = new Point(Gx, Gy);
  this.name = name;
  this._oid = oid;
  
  this.contains = function (p) {
    return Integer.modulo(((p.y ** BigInt(2)) - ((p.x ** BigInt(3)) + (this.A * p.x) + this.B)), this.P) == BigInt(0);
  };
  
  this.length = function () {
    return Math.floor((1 + this.N.toString(16).length) / 2);
  };
  
  this.oid = function() {
    return this._oid.slice();
  }
};

Curve.secp256k1 = new Curve.CurveFp(
    BigInt("0"),
    BigInt("7"),
    BigInt("115792089237316195423570985008687907853269984665640564039457584007908834671663"),
    BigInt("115792089237316195423570985008687907852837564279074904382605163141518161494337"),
    BigInt("55066263022277343669578718895168534326250603453777594175500187360389116729240"),
    BigInt("32670510020758816978083085130507043184471273380659243275938904335757337482424"),
    "secp256k1",
    [1, 3, 132, 0, 10]
);

Curve.prime256v1 = new Curve.CurveFp(
    BigInt("0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc"),
    BigInt("0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
    BigInt("0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
    BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
    BigInt("0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
    BigInt("0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
    "prime256v1",
    [1, 2, 840, 10045, 3, 1, 7]
);

Curve.secp384r1 = new Curve.CurveFp(
    BigInt("0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc"),
    BigInt("0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef"),
    BigInt("0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"),
    BigInt("0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"),
    BigInt("0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"),
    BigInt("0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"),
    "secp384r1",
    [1, 3, 132, 0, 34]
);

Curve.supportedCurves = [Curve.secp256k1, Curve.prime256v1, Curve.secp384r1];

// Throws the same error PrivateKey.fromDer and PublicKey.fromDer raised for an unknown curve.
Curve.getByOid = function (oid) {
    for (let i = 0; i < Curve.supportedCurves.length; i++) {
        const entry = Curve.supportedCurves[i];
        if (Array.isArray(entry._oid) && entry._oid.equals(oid)) {
            return entry;
        }
    }
    const supportedCurvesNames = Curve.supportedCurves.map((x) => x.name);
    throw new Error(
        "Unknown curve with oid " + oid
        + ". Only the following are available: " + supportedCurvesNames
    );
};

Array.prototype.equals = function (array) {
    // if the other array is a falsy value, return
    if (!array)
        return false;

    // compare lengths - can save a lot of time 
    if (this.length != array.length)
        return false;

    for (var i = 0, l=this.length; i < l; i++) {
        // Check if we have nested arrays
        if (this[i] instanceof Array && array[i] instanceof Array) {
            // recurse into the nested arrays
            if (!this[i].equals(array[i]))
                return false;       
        }           
        else if (this[i] != array[i]) { 
            // Warning - two different object instances will never be equal: {x:20} != {x:20}
            return false;   
        }           
    }       
    return true;
}
