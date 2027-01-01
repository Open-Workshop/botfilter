//! Server-only artwork, in a 24-unit square. A clue is a line drawing.
//! The field uses an independently drawn silhouette of the same object.
use caprs::{
    click::{self, Answer},
    image::{Rgba, RgbaImage, imageops},
};
use rand::Rng;
use zeno::{Cap, Fill, Join, Mask, Stroke, Transform};

struct Picture {
    clue: &'static str,
    field: &'static str,
}

const PICTURES: &[Picture] = &[
    // Umbrella
    Picture {
        clue: "M2 12Q3 4 12 4Q21 4 22 12ZM12 2V4M12 12V19C12 23 6 23 6 19",
        field: "M1 14Q1 5 11 4V2H13V4Q23 5 23 14Q18 11 13 14V18C13 25 4 24 4 18H7C7 21 11 21 11 18V14Q6 11 1 14Z",
    },
    // Fish
    Picture {
        clue: "M6 12Q10 1 19 9L22 12L19 15Q10 23 6 12L2 16V8ZM14 6.8Q11 12 14 17.2M17 11H17.2",
        field: "M1 5L7 9Q10 6 12 6L11 2L17 6Q22 8 23 12Q20 18 13 18L9 21L10 17L7 15L1 19L3 12ZM16 10A1.5 1.5 0 1 0 19 10A1.5 1.5 0 1 0 16 10",
    },
    // Note
    Picture {
        clue: "M9 17V6L21 3V14M9 10L21 7M9 17Q9 21 5 21C0 21 1 15 6 15Q9 15 9 17ZM21 14Q21 18 17 18C12 18 13 12 18 12Q21 12 21 14Z",
        field: "M9 3Q15 6 20 1V16C20 22 10 23 10 18Q10 14 17 14V9Q13 11 9 10V18C9 24 0 24 0 20Q0 16 6 16V3Z",
    },
    // Crown
    Picture {
        clue: "M2 6L7 11L12 4L17 11L22 6L19 17H5ZM6 20H18",
        field: "M1 6L8 10L12 2L16 10L23 6L20 18H4ZM4 19H20V22H4ZM10 13L12 10L14 13L12 16Z",
    },
    // House
    Picture {
        clue: "M2 11L12 3L22 11M5 9V21H10V14H14V21H19V9",
        field: "M1 11L12 1L16 5V3H20V9L23 12V13H20V22H14V15H10V22H4V13H1ZM10 9H14V12H10Z",
    },
    // Heart
    Picture {
        clue: "M12 21C9 18 2 14 2 8C2 3 8 1 12 6C16 1 22 3 22 8C22 14 15 18 12 21Z",
        field: "M12 22C6 16 1 13 1 8C1 1 9 0 12 6C16 0 23 3 23 9C23 14 17 19 12 22Z",
    },
    // Key
    Picture {
        clue: "M12 10A5.5 5.5 0 1 0 12 14H16V17H19V14H22V10ZM5 12H6",
        field: "M12 14A6.5 6.5 0 1 1 12 10L23 10V17H20V14H18V16H15V14ZM4 12A2 2 0 1 0 8 12A2 2 0 1 0 4 12",
    },
    // Mushroom
    Picture {
        clue: "M2 13C2 0 22 0 22 13ZM9 13L8 20Q12 22 16 20L15 13M8 9L9 8M14 9H14.5",
        field: "M2 15C-1 8 6 2 12 2C19 2 25 10 22 15H15L17 20Q12 24 7 20L9 15ZM5 11A2 2 0 1 0 9 11A2 2 0 1 0 5 11M10 6A2 2 0 1 0 14 6A2 2 0 1 0 10 6M16 11A2 2 0 1 0 20 11A2 2 0 1 0 16 11",
    },
    // Bolt
    Picture {
        clue: "M14 2L4 14H11L10 22L20 9H13Z",
        field: "M10 1H20L14 9H21L6 23L10 14H3Z",
    },
    // Tree
    Picture {
        clue: "M12 2L6 10H9L3 18H21L15 10H18ZM12 18V22",
        field: "M12 1L19 9H16L21 14H18L23 19H14V23H10V19H1L6 14H3L8 9H5Z",
    },
    // Cup
    Picture {
        clue: "M3 8H17V16Q17 21 12 21H8Q3 21 3 16ZM17 10H19C23 10 23 16 19 16H17M8 3V5M12 2V5",
        field: "M1 7H20C25 7 24 16 17 16Q16 19 13 19H7Q2 18 1 7ZM17 10V14Q21 14 20 10ZM1 20H20V22H1ZM6 1H8V5H6ZM11 2H13V5H11Z",
    },
    // Plane
    Picture {
        clue: "M10 10Q10 2 12 2Q14 2 14 10L22 15L14 14V18L17 21H7L10 18V14L2 15Z",
        field: "M10 8L10 4Q12 -2 14 4L14 8L23 14V16L14 13V18L17 20V23L12 21L7 23V20L10 18V13L1 16V14Z",
    },
    // Camera
    Picture {
        clue: "M2 8H7L9 5H15L17 8H22V20H2ZM16 14A4 4 0 1 1 8 14A4 4 0 1 1 16 14",
        field: "M1 6H5L8 3H15L18 6H23V21H1ZM17 13A5 5 0 1 0 7 13A5 5 0 1 0 17 13M18 8H21V10H18Z",
    },
    // Sailboat
    Picture {
        clue: "M2 16H22L18 21H6ZM11 13H3L11 3ZM15 6L20 13H15Z",
        field: "M1 17H23L19 22H6ZM10 15H1L10 4ZM12 1Q21 7 22 15H12Z",
    },
    // Star
    Picture {
        clue: "M12 2L15 9L22 10L17 15L18 22L12 18L6 22L7 15L2 10L9 9Z",
        field: "M12 1L15 8L23 8L17 14L19 22L12 17L5 22L7 14L1 8L9 8Z",
    },
    // Moon
    Picture {
        clue: "M21 15A10 10 0 0 1 9 3A9 9 0 1 0 21 15Z",
        field: "M16 2C6 8 14 19 23 14A11 11 0 1 1 16 2Z",
    },
    // Lock
    Picture {
        clue: "M4 10H20V21H4ZM7 10V7C7 0 17 0 17 7V10M12 14V17",
        field: "M3 9H6V7C6 -1 18 -1 18 7V9H21V22H3ZM9 9H15V7C15 3 9 3 9 7ZM11 16V19H13V16A2 2 0 1 0 11 16",
    },
    // Scissors
    Picture {
        clue: "M9 17A3.5 3.5 0 1 1 2 17A3.5 3.5 0 1 1 9 17M22 17A3.5 3.5 0 1 1 15 17A3.5 3.5 0 1 1 22 17M8 15L19 3M16 15L5 3",
        field: "M8 14L3 1L12 10L21 1L16 14A4.5 4.5 0 1 1 13 16L12 14L11 16A4.5 4.5 0 1 1 8 14ZM5 18A1.7 1.7 0 1 0 8.4 18A1.7 1.7 0 1 0 5 18M15.6 18A1.7 1.7 0 1 0 19 18A1.7 1.7 0 1 0 15.6 18",
    },
];

// Smooth local variation: move the entire contour at a given depth together.
// The amplitude is bounded to keep fine features like handles and keyholes open.
fn bend(image: &RgbaImage, rng: &mut impl Rng) -> RgbaImage {
    let (width, height) = image.dimensions();
    let frequency = rng.random_range(4.0..8.0);
    let phase = rng.random_range(0.0..std::f32::consts::TAU);
    let vertical = rng.random_bool(0.5);
    let amplitude = width as f32 * rng.random_range(0.025..=0.055);
    let shifts: Vec<_> = (0..width)
        .map(|i| {
            let t = i as f32 / width as f32;
            amplitude * (frequency * t + phase).sin() * (std::f32::consts::PI * t).sin()
        })
        .collect();
    RgbaImage::from_fn(width, height, |x, y| {
        let (along, across) = if vertical { (y, x) } else { (x, y) };
        let src = along as f32 + shifts[across as usize];
        let alpha = |index: i32| {
            let (sx, sy) = if vertical {
                (x, index as u32)
            } else {
                (index as u32, y)
            };
            image.get_pixel_checked(sx, sy).map_or(0., |p| p[3] as f32)
        };
        let lo = src.floor() as i32;
        let fraction = src - lo as f32;
        Rgba([
            255,
            255,
            255,
            (alpha(lo) * (1. - fraction) + alpha(lo + 1) * fraction) as u8,
        ])
    })
}

fn draw(picture: &Picture, size: u32, clue: bool, rng: &mut impl Rng) -> RgbaImage {
    let path = if clue { picture.clue } else { picture.field };
    let mut mask = Mask::new(path);
    let scale = size as f32 / 24.;
    let width = if clue {
        1.0
    } else {
        rng.random_range(0.84..=1.0)
    };
    let height = if clue {
        1.0
    } else {
        rng.random_range(0.86..=1.0)
    };
    let shear = if clue {
        0.0
    } else {
        rng.random_range(-0.1..=0.1)
    };
    let transform = Transform::new(
        width * scale,
        0.,
        shear * scale,
        height * scale,
        (1. - width - shear) * size as f32 / 2.,
        (1. - height) * size as f32 / 2.,
    );
    mask.size(size, size).transform(Some(transform));
    let mut stroke = Stroke::new(rng.random_range(1.8..=2.2));
    let ink = if clue {
        mask.style(stroke.join(Join::Round).cap(Cap::Round));
        [40, 58, 87]
    } else {
        mask.style(Fill::EvenOdd);
        [255; 3]
    };
    let (alpha, _) = mask.render();
    let image = RgbaImage::from_fn(size, size, |x, y| {
        Rgba([ink[0], ink[1], ink[2], alpha[(y * size + x) as usize]])
    });
    if clue { image } else { bend(&image, rng) }
}

pub fn symbols(rng: &mut impl Rng) -> click::Symbols {
    click::Symbols::Shapes(
        PICTURES
            .iter()
            .enumerate()
            .map(|(i, p)| click::Shape::new(format!("{i:02}"), draw(p, 48, false, rng)))
            .collect(),
    )
}

pub fn hint(options: &click::Options, answer: &Answer, rng: &mut impl Rng) -> RgbaImage {
    let size = options.thumbnail_size;
    let slot = size.width / answer.targets().len() as u32;
    let mut hint = RgbaImage::from_pixel(size.width, size.height, Rgba([244, 247, 252, 255]));
    for (i, t) in answer.targets().iter().enumerate() {
        let p = &PICTURES[t.label().parse::<usize>().expect("internal shape index")];
        let side = rng
            .random_range(options.thumbnail_symbol_size.clone())
            .min(slot - 4)
            .min(size.height - 4);
        let x = (size.width - slot * answer.targets().len() as u32) / 2
            + i as u32 * slot
            + (slot - side) / 2;
        imageops::overlay(
            &mut hint,
            &draw(p, side, true, rng),
            x.into(),
            ((size.height - side) / 2).into(),
        );
    }
    hint
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng, rngs::StdRng};

    #[test]
    fn every_pair_is_distinct_and_visible_at_mobile_size() {
        let mut rng = StdRng::seed_from_u64(42);
        for (i, picture) in PICTURES.iter().enumerate() {
            assert_ne!(picture.field, picture.clue);
            assert!(
                PICTURES[..i]
                    .iter()
                    .all(|other| other.clue != picture.clue && other.field != picture.field)
            );
            for clue in [false, true] {
                for _ in 0..8 {
                    let image = draw(picture, 24, clue, &mut rng);
                    assert!(
                        image.pixels().filter(|p| p[3] > 128).count() > 48,
                        "picture {i}"
                    );
                }
            }
        }
    }
}
