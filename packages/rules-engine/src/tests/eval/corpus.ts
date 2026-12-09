/**
 * Synthetic evaluation corpus (no real people). `{{type|value}}` marks what a perfect
 * detector must find; unannotated text is a false-positive trap.
 */
export interface EvalCase {
  id: string;
  text: string;
}

export const evalCorpus: EvalCase[] = [
  // --- Parties and identity -------------------------------------------------------------
  {
    id: 'party-dni-contextual',
    text: 'Denunciante: {{person_name|Maria Elena Torres Vega}} DNI {{dni|45678912}}. Expediente: 1234-2024/CCO.',
  },
  {
    id: 'party-line-uppercase',
    text: 'DEMANDADO: {{person_name|Carlos Alberto Quispe Mamani}}\nDomicilio procesal: {{address|Jr. Los Olivos 245}}, Lima.',
  },
  {
    id: 'party-reclamante',
    text: 'El reclamante {{person_name|Rosa Mercedes Huaman Flores}} presento su reclamo ante la oficina.',
  },
  {
    id: 'judicial-signature',
    text: 'Se resuelve declarar fundada la demanda.\n\n{{person_name|JORGE LUIS PAREDES CASTRO}}\nJuez titular',
  },
  {
    id: 'sr-sra-honorific',
    text: 'Se notifico a la Sra. {{person_name|Lucia Fernanda Rojas Salas}} en la fecha indicada.',
  },
  {
    id: 'dni-context-variants',
    text: 'Documento nacional de identidad {{dni|71234567}}; y D.N.I. {{dni|40123456}} del apoderado.',
  },
  {
    id: 'dni-bare-eight-digits',
    text: 'El administrado con {{dni|08765432}} acudio a la audiencia.',
  },
  {
    id: 'foreigner-card',
    text: 'Presento carne de extranjeria {{foreigner_card|001234567}} vigente.',
  },
  {
    id: 'passport',
    text: 'Viajo con pasaporte {{passport|PE1234567}} emitido en Lima.',
  },
  {
    id: 'natural-person-ruc',
    text: 'Factura emitida por RUC {{ruc|10456789019}} a nombre del titular.',
  },
  // --- Contact --------------------------------------------------------------------------
  {
    id: 'email-and-phone',
    text: 'Escribir a {{email|persona.demo@example.com}} o llamar al {{phone|987 654 321}}.',
  },
  {
    id: 'email-uppercase',
    text: 'Correo del testigo: {{email|TESTIGO.UNO@CORREO.PE}}.',
  },
  {
    id: 'phone-with-country-code',
    text: 'Celular de contacto {{phone|+51 912 345 678}}.',
  },
  {
    id: 'phone-context-landline',
    text: 'Telefono: {{phone|(01) 456-7890}} (oficina).',
  },
  {
    id: 'address-avenida',
    text: 'Vive en {{address|Av. Los Alamos 1450 Dpto 302}}, distrito de Miraflores.',
  },
  {
    id: 'address-calle-mz',
    text: 'Reside en {{address|Mz. B Lote 12 Asentamiento Humano Nueva Esperanza}}, Callao.',
  },
  {
    id: 'location-domicilio',
    text: 'La demandante {{location_data|domicilio en Urbanizacion Santa Rosa}}, segun ficha.',
  },
  {
    id: 'ip-and-url',
    text: 'Acceso desde {{ip_address|190.12.45.78}} via {{url|https://portal.cliente-privado.pe/usuario/8812}}.',
  },
  // --- Financial ------------------------------------------------------------------------
  {
    id: 'card-visa',
    text: 'Tarjeta {{credit_card|4111 1111 1111 1111}} vence 12/28.',
  },
  {
    id: 'card-mastercard-dashes',
    text: 'Pago con {{credit_card|5500-0000-0000-0004}} aprobado.',
  },
  {
    id: 'bank-account',
    text: 'Depositar en cuenta {{bank_account|19123456789012}} del Banco Demo.',
  },
  {
    id: 'cci',
    text: 'CCI {{bank_account|00219100123456789012}} para transferencias.',
  },
  // --- Sensitive ------------------------------------------------------------------------
  {
    id: 'health-clinical-history',
    text: 'Adjunta {{health_data|historia clinica}} del paciente con diagnostico reservado.',
  },
  {
    id: 'biometric',
    text: 'El registro usa {{biometric_data|huella dactilar}} y {{biometric_data|reconocimiento facial}}.',
  },
  {
    id: 'minor',
    text: 'La declaracion corresponde a un {{minor_data|menor de edad}} de 9 anos.',
  },
  {
    id: 'vehicle-plate',
    text: 'Vehiculo placa {{license_plate|ABC-123}} involucrado en el hecho.',
  },
  {
    id: 'signature-field',
    text: 'Firmado por {{signature|Mario Antonio Vega Diaz}} el dia de la fecha.',
  },
  // --- False-positive traps (nothing must be detected) ---------------------------------
  {
    id: 'trap-case-number',
    text: 'EXPEDIENTE N.º 014-2025/MPP-SIA. Resolucion N.º 00045678.',
  },
  {
    id: 'trap-legal-entity-ruc',
    text: 'Proveedor: Banco de Lima SAC con RUC 20100070970.',
  },
  {
    id: 'trap-invalid-ruc',
    text: 'RUC 20123456789 activo segun consulta.',
  },
  {
    id: 'trap-menor-cuantia',
    text: 'Se tramita como proceso de menor cuantia y de menor jerarquia.',
  },
  {
    id: 'trap-public-institution-contact',
    text: 'Mesa de partes: mesadepartes@minjus.gob.pe, telefono (01) 204-8020.',
  },
  {
    id: 'trap-headings',
    text: 'CAPITULO PRIMERO\nDISPOSICIONES GENERALES\nArticulo 1. Objeto de la ley.',
  },
  {
    id: 'trap-legal-citation',
    text: 'Conforme a la Ley N.º 29733, Ley de Proteccion de Datos Personales, y su Reglamento.',
  },
  {
    id: 'trap-dates-and-amounts',
    text: 'El 12 de marzo de 2024 se abono S/ 15,430.50 por concepto de costas.',
  },
  {
    id: 'trap-org-name-only',
    text: 'La Municipalidad Provincial de Piura emitio la ordenanza respectiva.',
  },
  {
    id: 'trap-expediente-digits-near-dni-word',
    text: 'Segun el expediente 12345678 del juzgado civil.',
  },
  {
    id: 'phone-bare-mobile-spaced',
    text: 'Contactar al {{phone|997 976 780}} en horario de oficina.',
  },
  {
    id: 'phone-bare-landline-lima',
    text: 'Su fijo es {{phone|014567890}} y el de provincia {{phone|054 123 456}}.',
  },
  {
    id: 'trap-long-number-not-phone',
    text: 'Expediente 0145678901234 y partida 123456789.',
  },
  {
    id: 'trap-institutional-heading-propiedad',
    text: 'INSTITUTO NACIONAL DE DEFENSA DE LA COMPETENCIA Y DE LA PROTECCION DE LA PROPIEDAD INTELECTUAL',
  },
  {
    id: 'trap-tribunal-heading',
    text: 'TRIBUNAL DE DEFENSA DE LA COMPETENCIA Y DE LA PROPIEDAD INTELECTUAL. Sala Especializada en Proteccion al Consumidor.',
  },
  {
    id: 'trap-legal-citations',
    text: 'El articulo 370 del Codigo Procesal Civil y el Decreto Supremo 004-2019-JUS, Ley del Procedimiento Administrativo General, aplican al ordenamiento juridico.',
  },
  // --- Contextual sensitive data -------------------------------------------------------
  {
    id: 'diagnosis-condition',
    text: 'Paciente con diagnostico de {{health_data|diabetes tipo 2}} desde 2019.',
  },
  {
    id: 'minor-article',
    text: 'Se escucho al {{minor_data|menor}} en camara Gesell.',
  },
  {
    id: 'trap-pena-menor',
    text: 'Corresponde una pena menor a diez anos; el monto menor que el pactado se devuelve.',
  },
  {
    id: 'biometric-iris',
    text: 'El acceso requiere lectura de {{biometric_data|iris}} del empleado.',
  },
  // --- Context / robustness -------------------------------------------------------------
  {
    id: 'multi-entity-paragraph',
    text: 'Agraviado: {{person_name|Pedro Pablo Ramos Ibarra}} DNI {{dni|42345678}}, correo {{email|pedro.ramos@example.org}}, telefono {{phone|954 321 876}}.',
  },
  {
    id: 'name-in-sentence-with-title',
    text: 'Declaro el testigo {{person_name|Juan Carlos Mendoza Rivera}}, quien indico conocer los hechos.',
  },
  {
    id: 'surname-first-format',
    text: 'Apellidos y nombres: {{person_name|GARCIA LOPEZ, ANA MARIA}}',
  },
  {
    id: 'coreference-short-form',
    text: 'Denunciante: {{person_name|Ana Maria Garcia Lopez}}. Mas adelante, {{person_name|Ana Maria}} ratifica su version.',
  },
  {
    id: 'coreference-surname-with-honorific',
    text: 'Representante: {{person_name|Luis Alberto Castillo Rivas}}. La defensa del senor {{person_name|Castillo}} presento descargos.',
  },
  {
    id: 'phone-no-context-spaced',
    text: 'Contactar al {{phone|999-888-777}} en horario de oficina.',
  },
  {
    id: 'email-near-punctuation',
    text: '(escribir a {{email|contacto@estudio-demo.com}}).',
  },
  {
    id: 'ocr-noisy-dni',
    text: 'D N I : {{dni|47856231}} (lectura OCR).',
  },
];
