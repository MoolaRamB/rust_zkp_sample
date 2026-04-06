// Import the BLS12-381 elliptic curve and its scalar field (Fr = field of numbers we use)
use ark_bls12_381::{Bls12_381, Fr};

use anyhow::Result;

// Import Groth16 proving system and helper to prepare verifying key
use ark_groth16::{Groth16, prepare_verifying_key};

// Import R1CS (constraint system) traits and types
use ark_relations::r1cs::{
    ConstraintSynthesizer,      // Trait to define circuits
    ConstraintSystem,           // Actual constraint system storage
    ConstraintSystemRef,        // Reference wrapper (shared pointer)
    SynthesisError,             // Errors during constraint creation
};

// Random number generator (used for proof randomness)
use ark_std::rand::thread_rng;


// Define a circuit structure
#[derive(Clone)] // Needed because we reuse the circuit multiple times
struct SquareCircuit {
    pub x: Option<Fr>, // Secret value (witness). Option because it may be missing
}


// Implement how the circuit behaves
// trait for struct
// Trait: In Rust, a trait is like an interface in other languages. It says “any type that implements me must provide these functions.”
// ConstraintSynthesizer<Fr> is a trait from ark_relations::r1cs that requires to define a function called generate_constraints which describes the circuit logic
impl ConstraintSynthesizer<Fr> for SquareCircuit {

    // This function defines ALL constraints of the circuit
    // cs is a reference to the constraint system
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {

        // Create a PRIVATE variable (witness)
        // If x is None → error
        let x = cs.new_witness_variable(|| {
            self.x.ok_or(SynthesisError::AssignmentMissing)
        })?;

        // Create a PUBLIC input variable (known to verifier)
        // Here we fix it to 25 → we are proving x^2 = 25 so its an Unsigned 32-bit integer so 25u32 u32 is not mandatory
        let public_input = cs.new_input_variable(|| Ok(Fr::from(25u32)))?;

        // Enforce constraint: x * x = 25
        // In R1CS form: (A * B = C)
        cs.enforce_constraint(x.into(), x.into(), public_input.into())?;

        // Return success
        Ok(())
    }
}


pub fn run_numeric() -> Result<()> {

    // Create random number generator (needed for cryptographic randomness)
    let mut rng = thread_rng();

    // Define the secret value (witness)
    // this is the secret we want to preserve or not tell publicaly
    let x_value = Fr::from(5u32); // We secretly know x = 5

    // Create the circuit with this witness
    //some is a rust function cause we are using option in our constraint defination
    //  enum Option<T> {
    //     Some(T),
    //     None,
    // }
    let circuit = SquareCircuit { x: Some(x_value) };


    // -------------------------------
    // DEBUG: Check if constraints are satisfied
    // -------------------------------

    // Create an empty constraint system
    let cs = ConstraintSystemRef::new(ConstraintSystem::<Fr>::new());

    // Generate constraints using the circuit
    // clone() is needed because generate_constraints consumes self
    circuit.clone().generate_constraints(cs.clone()).unwrap();

    // Check if constraints hold (i.e., does x*x = 25?)
    println!("Constraints satisfied? {:?}", cs.is_satisfied().unwrap());

    // If constraints fail → stop program (avoid panic later)
    if !cs.is_satisfied().unwrap() {
        println!("Constraints not satisfied. Cannot generate proof.");
        return Ok(());
    }


    // -------------------------------
    // SETUP: Generate proving + verifying keys
    // -------------------------------

    // Generate parameters (trusted setup)
    // Converts constraints → cryptographic form
    // this params needs to be kept safe
    let params = Groth16::<Bls12_381>::generate_random_parameters_with_reduction(
        circuit,   // circuit definition
        &mut rng,  // randomness
    ).unwrap();

    // Prepare verifying key for efficient verification
    // this needs to be sent to verifier so verification can be done it is required and safe to share
    // pvk is public and needed by verifier.
    // Prover does not need pvk to create a proof.
    // If verifier already has pvk, no need to send it every time — just send the proof and public inputs.

    let pvk = prepare_verifying_key(&params.vk);


    // -------------------------------
    // PROVING: Create zero-knowledge proof
    // -------------------------------

    // Create circuit again (prover uses witness)
    // prover creates a proof with what info it has which will be sent to verifier
    let proof_circuit = SquareCircuit { x: Some(x_value) };

    // Generate proof using:
    // - circuit (with witness)
    // - proving key (inside params)
    // - randomness
    // this is proof which will be transferred to verifier that i have this proof which satisfies the constraint
    let proof = Groth16::<Bls12_381>::create_random_proof_with_reduction(
        proof_circuit,
        &params,
        &mut rng,
    ).unwrap();

    // Print proof (A, B, C elliptic curve points)
    // now proof is looking like this Proof: Proof { a: (439124085169309985554813754253713186139162687912058149951860231798704191146555320086296347651835236464922007667021, 692475159087436311566620012645986258045460004639318449537562542051703654127642050812991670140459191392536289545068), b: (QuadExtField(2199440020035832430442757950914842464416874579248372242390090716196162367511168071725842774620146953427287710145444 + 3082874023830398843577305422517011607035540814939569255497826055560848030287117738072750404136972955335784369709729 * u), QuadExtField(3129863056039564390936314014799370758215974513931451038831493161537009194924695718911395438659829203486424178209763 + 1033050819911750318062733772427280605602914843500825340970632390177422847218801058626302899166383582662334319373807 * u)), c: (3415706999556702643450438536317661965533025795545651099496769124284158648591477797408833310422011622269678864671136, 1212908985490314240835483243244536043543209428693754750088172351568096888890582735364900882125890066272542321231031) }
    println!("Proof: {:?}", proof);


    // -------------------------------
    // VERIFICATION
    // -------------------------------

    // Public input that verifier knows
    // Must match what circuit expects (25)
    let public_input = vec![Fr::from(25u32)];

    // Verify proof:
    // Checks cryptographic equation (pairing check)

    // pvk is safe to share; it contains no secrets.
    // Only the proving key (params) must remain secret.  

    let is_valid = Groth16::<Bls12_381>::verify_proof(
        &pvk,           // verifying key
        &proof,         // proof generated
        &public_input,  // public inputs
    ).unwrap();

    // Print result
    println!("Proof is valid: {}", is_valid);
    Ok(())
}

// note: research deep about Merkle proof